// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"next-terminal/server/common/guacamole"
	"next-terminal/server/model"
	"next-terminal/server/repository"
)

// fakeRdpServer 应答 X.224 协商（选中的协议为 selected），selected 非 0 时升级到 TLS
func fakeRdpServer(t *testing.T, selected byte) (addr string, fingerprint string) {
	return fakeRdpServerNeg(t, 0x02, selected, 0)
}

// fakeRdpServerNeg negType 为协商响应类型（2 成功、3 失败，0 表示不带协商数据的老服务器）；maxTLS 非 0 时限制 TLS 版本
func fakeRdpServerNeg(t *testing.T, negType, selected byte, maxTLS uint16) (addr string, fingerprint string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "WIN-TEST"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				req := make([]byte, 19)
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				if negType == 0 {
					// TPKT + X.224 CC，没有协商数据
					_, _ = conn.Write([]byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00})
					return
				}
				// TPKT + X.224 CC + RDP_NEG_RSP / RDP_NEG_FAILURE
				_, _ = conn.Write([]byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
					negType, 0x00, 0x08, 0x00, selected, 0x00, 0x00, 0x00})
				if negType != 0x02 || selected == 0 {
					return
				}
				tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
					MinVersion: tls.VersionTLS10, MaxVersion: maxTLS})
				_ = tc.Handshake()
			}(conn)
		}
	}()
	return ln.Addr().String(), normalizeCertFingerprints("sha256:" + hex.EncodeToString(sum[:]))
}

func TestProbeRdp(t *testing.T) {
	addr, want := fakeRdpServer(t, 0x02)
	got, err := probeRdp(addr, 5*time.Second)
	if err != nil || got.fingerprint != want || got.securityFor() != "nla" {
		t.Fatalf("got %+v, %v; want %q", got, err, want)
	}
	// 服务器选中的协议决定 security：TLS → tls，CredSSP / CredSSP 扩展 → nla
	for selected, sec := range map[byte]string{0x01: "tls", 0x02: "nla", 0x08: "nla"} {
		a, _ := fakeRdpServer(t, selected)
		if p, err := probeRdp(a, 5*time.Second); err != nil || p.securityFor() != sec {
			t.Errorf("selected %#x: %+v, %v; want %s", selected, p, err, sec)
		}
	}
	// 只支持旧的 RDP 安全层：选中 0、协商失败 SSL_NOT_ALLOWED / SSL_CERT_NOT_ON_SERVER、不带协商数据的老服务器
	for _, tc := range []struct{ neg, val byte }{{0x02, 0}, {0x03, 2}, {0x03, 3}, {0, 0}} {
		a, _ := fakeRdpServerNeg(t, tc.neg, tc.val, 0)
		if _, err := probeRdp(a, 5*time.Second); !errors.Is(err, errRdpLegacyOnly) {
			t.Errorf("neg %#x/%d: err = %v, want legacy-only", tc.neg, tc.val, err)
		}
	}
	// 旧服务器只支持 TLS 1.0：仍能取到证书
	old, oldWant := fakeRdpServerNeg(t, 0x02, 0x01, tls.VersionTLS10)
	if p, err := probeRdp(old, 5*time.Second); err != nil || p.fingerprint != oldWant {
		t.Fatalf("TLS 1.0 server: %+v, %v", p, err)
	}
}

// 校验证书时按协商结果选 security；只支持旧安全层时拒绝连接；资产属性只能指定 nla / tls / nla-ext
func TestPrepareRdpVerify(t *testing.T) {
	ctx := tctx
	verify := func(extra ...string) map[string]string {
		m := map[string]string{guacamole.VerifyCert: "true"}
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return m
	}
	if sec, err := prepareRdpVerify(ctx, "a", "127.0.0.1:1", false, map[string]string{}); sec != "" || err != nil {
		t.Fatalf("no verify: %q %v", sec, err)
	}
	tlsOnly, _ := fakeRdpServer(t, 0x01)
	if sec, err := prepareRdpVerify(ctx, "a", tlsOnly, false, verify()); sec != "tls" || err != nil {
		t.Fatalf("tls server: %q %v", sec, err)
	}
	legacy, _ := fakeRdpServerNeg(t, 0x02, 0, 0)
	if _, err := prepareRdpVerify(ctx, "a", legacy, false, verify()); !errors.Is(err, errRdpLegacyOnly) {
		t.Fatalf("legacy-only server not refused: %v", err)
	}
	// 资产指定 rdp / any 不生效，按协商结果
	if sec, err := prepareRdpVerify(ctx, "a", tlsOnly, false, verify(guacamole.Security, "rdp")); sec != "tls" || err != nil {
		t.Fatalf("rdp override: %q %v", sec, err)
	}
	// 资产指定 nla-ext：不需要协商
	if sec, err := prepareRdpVerify(ctx, "a", "127.0.0.1:1", false, verify(guacamole.Security, "nla-ext")); sec != "nla-ext" || err != nil {
		t.Fatalf("nla-ext override: %q %v", sec, err)
	}
	// 连不上又没有指定：拒绝，不退回 any
	if _, err := prepareRdpVerify(ctx, "a", "127.0.0.1:1", false, verify()); err == nil {
		t.Fatal("unreachable server accepted")
	}
	// 经 RDP 网关：无法协商，默认 nla
	if sec, err := prepareRdpVerify(ctx, "a", "127.0.0.1:1", true, verify()); sec != "nla" || err != nil {
		t.Fatalf("gateway: %q %v", sec, err)
	}
}

// 首次连接记录指纹并保存到资产属性；已有指纹、未打开首次信任、经 RDP 网关时不取证书
func TestEnsureRdpCertFingerprint(t *testing.T) {
	ctx := tctx
	addr, want := fakeRdpServer(t, 0x01)
	assetId := "asset-rdp-tofu-5c2e"
	if err := repository.AssetRepository.Create(ctx, &model.Asset{ID: assetId, Name: "rdp-tofu-5c2e", Protocol: "rdp", IP: "127.0.0.1", Port: 3389}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = repository.AssetRepository.DeleteAttrByAssetId(ctx, assetId)
		_ = repository.AssetRepository.DeleteById(ctx, assetId)
	})

	attrs := map[string]string{guacamole.VerifyCert: "true", guacamole.CertTofu: "true"}
	_, _ = prepareRdpVerify(ctx, assetId, addr, true, attrs)
	if attrs[guacamole.CertFingerprints] != "" {
		t.Fatal("probed through an RDP gateway")
	}
	if sec, err := prepareRdpVerify(ctx, assetId, addr, false, attrs); err != nil || sec != "tls" {
		t.Fatalf("first connect: %q %v", sec, err)
	}
	if attrs[guacamole.CertFingerprints] != want {
		t.Fatalf("first connect: %q, want %q", attrs[guacamole.CertFingerprints], want)
	}
	// 比较并设置：已记录后，另一次并发的首次连接拿到的是已记录的值
	other := map[string]string{guacamole.VerifyCert: "true", guacamole.CertTofu: "true"}
	recordRdpCertFingerprint(ctx, assetId, "sha256:ff", other)
	if other[guacamole.CertFingerprints] != want {
		t.Fatalf("CAS: got %q, want %q", other[guacamole.CertFingerprints], want)
	}
	stored, err := repository.AssetRepository.FindAssetAttrMapByAssetId(ctx, assetId)
	if err != nil || stored[guacamole.CertFingerprints] != want {
		t.Fatalf("stored = %v, %v", stored, err)
	}
	// 之后的连接用记录的指纹，不再取证书（指纹不符时由 guacd 拒绝）
	pinned := map[string]string{guacamole.VerifyCert: "true", guacamole.CertTofu: "true", guacamole.CertFingerprints: "sha256:00"}
	_, _ = prepareRdpVerify(ctx, assetId, addr, false, pinned)
	if pinned[guacamole.CertFingerprints] != "sha256:00" {
		t.Fatal("existing fingerprint replaced")
	}
	// 未打开首次信任：不取证书
	off := map[string]string{guacamole.VerifyCert: "true"}
	_, _ = prepareRdpVerify(ctx, assetId, addr, false, off)
	if off[guacamole.CertFingerprints] != "" {
		t.Fatal("probed without cert-tofu")
	}

	// 下发给 guacd：校验打开、按记录的指纹；cert-tofu 不下发（避免启用 guacd 自带的容器内记录）
	c := guacamole.NewConfiguration()
	for k, v := range attrs {
		c.SetParameter(k, v)
	}
	applyRdpCertPolicy(attrs, "tls", c)
	if c.GetParameter(guacamole.IgnoreCert) != "false" || c.GetParameter(guacamole.CertFingerprints) != want {
		t.Fatalf("guacd params: %v", c.Parameters)
	}
	if _, ok := c.Parameters[guacamole.CertTofu]; ok {
		t.Fatal("cert-tofu passed to guacd")
	}
}
