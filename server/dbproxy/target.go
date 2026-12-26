// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strconv"
	"sync"

	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
)

// Target 会话要连接的上游数据库：经接入网关时 Host、Port 是本地隧道地址
type Target struct {
	Protocol string
	Host     string
	Port     int
	// ServerName 资产上填写的地址，校验 TLS 证书时使用
	ServerName string
	Username   string
	Password   string
	Database   string
	TLS        string
	// PublicKey MySQL 服务器公钥（PEM，资产上填写），见 nt.DbPublicKey
	PublicKey string
	// AllowMD5 PostgreSQL 允许在未加密的连接上使用 MD5 密码认证，见 nt.DbAllowMD5
	AllowMD5 bool

	closeOnce   sync.Once
	closeTunnel func()
}

// openTarget 按已解密的会话确定上游地址与凭证；资产配置了接入网关时打开 SSH 隧道
func openTarget(s *model.Session) (*Target, error) {
	// 资产属于会话所在的组织（docs/MULTI_ORG.md）
	attrs, err := repository.AssetRepository.FindAssetAttrMapByAssetId(orgctx.WithOrg(context.Background(), s.OrgId), s.AssetId)
	if err != nil {
		return nil, errors.New("获取资产属性失败：" + err.Error())
	}
	t := &Target{
		Protocol:   s.Protocol,
		Host:       s.IP,
		Port:       s.Port,
		ServerName: s.IP,
		Username:   dash(s.Username),
		Password:   dash(s.Password),
		Database:   attrs[nt.DbDatabase],
		TLS:        attrs[nt.DbTLS],
		PublicKey:  attrs[nt.DbPublicKey],
		AllowMD5:   attrs[nt.DbAllowMD5] == "true",
	}
	if s.AccessGatewayId != "" && s.AccessGatewayId != "-" {
		g, err := service.GatewayService.GetGatewayById(s.AccessGatewayId)
		if err != nil {
			return nil, errors.New("获取接入网关失败：" + err.Error())
		}
		host, port, err := g.OpenSshTunnel(s.ID, s.IP, s.Port)
		if err != nil {
			return nil, errors.New("创建隧道失败：" + err.Error())
		}
		t.Host, t.Port = host, port
		t.closeTunnel = func() { g.CloseSshTunnel(s.ID) }
	}
	return t, nil
}

func dash(v string) string {
	if v == "-" {
		return ""
	}
	return v
}

func (t *Target) Addr() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}

// Verified 是否以校验证书的 TLS 连接上游：只有这时才能把明文密码发给服务器。
// require（加密但不校验证书）挡不住中间人，按不安全处理
func (t *Target) Verified() bool {
	return t.TLS == "verify"
}

// TLSConfig 连接上游时使用的 TLS 配置，未开启时为 nil
func (t *Target) TLSConfig() *tls.Config {
	switch t.TLS {
	case "require":
		return &tls.Config{ServerName: t.ServerName, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	case "verify":
		return &tls.Config{ServerName: t.ServerName, MinVersion: tls.VersionTLS12}
	}
	return nil
}

// Close 关闭网关隧道（可重复调用）
func (t *Target) Close() {
	t.closeOnce.Do(func() {
		if t.closeTunnel != nil {
			t.closeTunnel()
		}
	})
}
