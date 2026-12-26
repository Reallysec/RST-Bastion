// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"next-terminal/server/common/guacamole"
	"next-terminal/server/log"
	"next-terminal/server/repository"
)

// 资产打开「校验服务器证书」后的 RDP 连接准备：
//
//  1. 安全协议：不能用 any 或 rdp。旧的 RDP 安全层没有 TLS，证书指纹和 CA 校验都不会执行，
//     中间人可以把协商降级到它。连接前 Bastion 自己协商一次（只取证书，不发凭据），按服务器选中的协议
//     下发 nla 或 tls；资产属性 security 可以指定 nla / tls / nla-ext。服务器只支持旧的 RDP 安全层时拒绝连接。
//  2. 首次信任（资产属性 cert-tofu）：还没有指纹时，把这次取到的证书指纹存进资产属性 cert-fingerprints，
//     之后 guacd 只信任它。不用 guacd 自带的 cert-tofu：它把指纹记在 guacd 容器里（FreeRDP known_hosts），
//     Bastion 看不到、不能按资产重置，容器重建后丢失。证书更换后，管理员在资产里清空指纹即可在下次连接时重新记录。
//
// 首次信任的固有前提：第一次连接时网络上没有中间人（与 SSH 主机密钥相同）。
// Bastion 与 guacd 各自解析主机名：两者解析结果不同（如分别使用不同的 DNS）时，记录的指纹来自 Bastion 连到的服务器，
// 与 guacd 连到的不符时 guacd 拒绝连接，不会放行未校验的连接。

const rdpCertProbeTimeout = 10 * time.Second

// RDP 协商的协议标志（MS-RDPBCGR 2.2.1.1.1）
const (
	rdpProtocolSSL     = 0x01
	rdpProtocolHybrid  = 0x02
	rdpProtocolHybridX = 0x08
)

var errRdpLegacyOnly = errors.New("该服务器只支持旧的 RDP 安全层（没有 TLS），无法校验服务器证书。请在服务器上启用 TLS 或 NLA，或关闭该资产的「校验服务器证书」")

// rdpVerifySecurity 校验证书时允许的 security 取值
var rdpVerifySecurity = map[string]bool{"nla": true, "tls": true, "nla-ext": true}

type rdpProbe struct {
	fingerprint string
	protocol    uint32
}

// securityFor 按服务器选中的协议给出 guacd 的 security 参数
func (p rdpProbe) securityFor() string {
	if p.protocol&(rdpProtocolHybrid|rdpProtocolHybridX) != 0 {
		return "nla"
	}
	return "tls"
}

// prepareRdpVerify 校验证书时返回要下发的 security，并在需要首次信任时记录指纹（更新 attributes）；
// 不校验证书时返回空字符串。返回错误时应拒绝连接
func prepareRdpVerify(ctx context.Context, assetId, addr string, viaRdpGateway bool, attributes map[string]string) (string, error) {
	if attributes[guacamole.VerifyCert] != "true" {
		return "", nil
	}
	override := attributes[guacamole.Security]
	if !rdpVerifySecurity[override] {
		override = ""
	}
	tofu := needRdpCertTofu(attributes)
	if override != "" && !tofu {
		return override, nil
	}
	if viaRdpGateway {
		// 经 RDP 网关时连不到目标，无法协商、取证书
		if tofu {
			log.Warn("经 RDP 网关连接，无法记录服务器证书指纹，按 CA 校验", log.String("assetId", assetId))
		}
		if override == "" {
			override = "nla"
		}
		return override, nil
	}
	probe, err := probeRdp(addr, rdpCertProbeTimeout)
	if errors.Is(err, errRdpLegacyOnly) {
		return "", err
	}
	if err != nil {
		if override != "" {
			log.Warn("获取 RDP 服务器证书失败，按 CA 校验", log.String("assetId", assetId), log.NamedError("err", err))
			return override, nil
		}
		return "", fmt.Errorf("无法与 RDP 服务器协商安全协议：%w", err)
	}
	if tofu {
		recordRdpCertFingerprint(ctx, assetId, probe.fingerprint, attributes)
	}
	if override != "" {
		return override, nil
	}
	return probe.securityFor(), nil
}

func recordRdpCertFingerprint(ctx context.Context, assetId, fp string, attributes map[string]string) {
	// 比较并设置：并发的两次首次连接只有一次的指纹被记录，另一次使用已记录的值
	stored, created, err := repository.AssetRepository.SetAttributeIfEmpty(ctx, assetId, guacamole.CertFingerprints, fp)
	if err != nil {
		log.Error("保存 RDP 服务器证书指纹失败", log.String("assetId", assetId), log.NamedError("err", err))
		return
	}
	if created {
		log.Info("首次连接，已记录 RDP 服务器证书指纹", log.String("assetId", assetId), log.String("fingerprint", fp))
	}
	attributes[guacamole.CertFingerprints] = stored
}

func needRdpCertTofu(attributes map[string]string) bool {
	if attributes[guacamole.VerifyCert] != "true" || attributes[guacamole.CertTofu] != "true" {
		return false
	}
	fp := attributes[guacamole.CertFingerprints]
	return fp == "" || fp == "-"
}

// probeTLSConfig 只用来读取证书（首次信任，之后由 guacd 按指纹校验）：放宽到 TLS 1.0 和包括 RSA 密钥交换在内的全部套件，
// 旧版 Windows Server 也能取到证书
func probeTLSConfig() *tls.Config {
	var suites []uint16
	for _, s := range tls.CipherSuites() {
		suites = append(suites, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		suites = append(suites, s.ID)
	}
	return &tls.Config{
		InsecureSkipVerify: true, // #nosec G402 -- 只读取证书
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       suites,
	}
}

// probeRdp 按 RDP 协商（X.224 Connection Request，请求 TLS / CredSSP）升级到 TLS，
// 返回服务器选中的协议和证书的 SHA-256 指纹（guacd cert-fingerprints 的格式 sha256:ab:cd:…）。只取证书，不发送任何凭据。
// 服务器只支持旧的 RDP 安全层时返回 errRdpLegacyOnly
func probeRdp(addr string, timeout time.Duration) (rdpProbe, error) {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return rdpProbe{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// TPKT(4) + X.224 CR(7) + RDP_NEG_REQ(8)：requestedProtocols = SSL | HYBRID | HYBRID_EX
	req := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00,
	}
	if _, err := conn.Write(req); err != nil {
		return rdpProbe{}, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return rdpProbe{}, err
	}
	n := int(binary.BigEndian.Uint16(hdr[2:]))
	if hdr[0] != 0x03 || n < 11 || n > 512 {
		return rdpProbe{}, errors.New("不是 RDP 服务")
	}
	body := make([]byte, n-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return rdpProbe{}, err
	}
	if body[1]&0xf0 != 0xd0 {
		return rdpProbe{}, errors.New("不是 RDP 服务")
	}
	// X.224 Connection Confirm 之后是 RDP_NEG_RSP（type 2）或 RDP_NEG_FAILURE（type 3）；没有协商数据的是只支持旧安全层的老服务器
	if len(body) < 15 {
		return rdpProbe{}, errRdpLegacyOnly
	}
	neg := body[7:]
	value := binary.LittleEndian.Uint32(neg[4:8])
	switch neg[0] {
	case 0x02:
		if value == 0 {
			return rdpProbe{}, errRdpLegacyOnly
		}
	case 0x03:
		// SSL_NOT_ALLOWED_BY_SERVER(2)、SSL_CERT_NOT_ON_SERVER(3)：服务器只用旧的 RDP 安全层
		if value == 2 || value == 3 {
			return rdpProbe{}, errRdpLegacyOnly
		}
		return rdpProbe{}, fmt.Errorf("服务器拒绝协商，错误码 %d", value)
	default:
		return rdpProbe{}, errors.New("无法识别的协商响应")
	}

	tc := tls.Client(conn, probeTLSConfig())
	if err := tc.Handshake(); err != nil {
		return rdpProbe{}, err
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return rdpProbe{}, errors.New("服务器没有提供证书")
	}
	sum := sha256.Sum256(certs[0].Raw)
	return rdpProbe{fingerprint: normalizeCertFingerprints("sha256:" + hex.EncodeToString(sum[:])), protocol: value}, nil
}
