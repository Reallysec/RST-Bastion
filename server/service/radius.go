// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"next-terminal/server/branding"
	"next-terminal/server/common/nt"
	"next-terminal/server/model"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2869"
)

// RADIUS：可作为第二因素（用户输入动态口令，以本系统用户名向 RADIUS 服务器验证），
// 也可作为主认证来源（RADIUS 账号的登录密码向 RADIUS 服务器验证，与 LDAP 账号类似）。
// 支持 PAP 与 CHAP；请求带 Message-Authenticator，响应里的 Message-Authenticator 必须校验通过（BlastRADIUS 缓解）。

// RADIUS 配置项
const (
	PropRadiusServer      = "radius-server" // host:port，默认端口 1812
	PropRadiusSecret      = "radius-secret"
	PropRadiusAuthMethod  = "radius-auth-method" // pap | chap
	PropRadiusTimeout     = "radius-timeout"     // 秒
	PropRadiusNasID       = "radius-nas-identifier"
	PropRadiusRequireMA   = "radius-require-message-authenticator"
	PropRadiusPrimary     = "radius-primary" // 作为主认证来源
	PropRadiusJIT         = "radius-jit"
	PropMfaRadiusEnable   = "mfa-radius-enable" // 作为第二因素
	radiusDefaultPort     = "1812"
	radiusIssuer          = "radius"
	radiusMaxPasswordSize = 128
)

// RadiusConfig RADIUS 客户端配置
type RadiusConfig struct {
	Server    string
	Secret    string
	CHAP      bool
	Timeout   time.Duration
	NasID     string
	RequireMA bool
}

// ErrRadiusReject RADIUS 服务器拒绝
var ErrRadiusReject = errors.New("RADIUS 服务器拒绝了认证")

var RadiusService = &radiusService{}

type radiusService struct{}

// LoadConfig 读取并校验 RADIUS 配置
func (s *radiusService) LoadConfig() (RadiusConfig, error) {
	secret, err := PropertyService.Secret(PropRadiusSecret)
	if err != nil {
		return RadiusConfig{}, err
	}
	c := RadiusConfig{
		Server:    strings.TrimSpace(PropertyService.String(PropRadiusServer, "")),
		Secret:    secret,
		CHAP:      PropertyService.String(PropRadiusAuthMethod, "pap") == "chap",
		Timeout:   time.Duration(PropertyService.Int(PropRadiusTimeout, 5, 1, 30)) * time.Second,
		NasID:     PropertyService.String(PropRadiusNasID, branding.Name),
		RequireMA: PropertyService.String(PropRadiusRequireMA, "true") == "true",
	}
	if c.Server == "" || c.Secret == "" {
		return RadiusConfig{}, errors.New("RADIUS 配置不完整")
	}
	if _, _, err := net.SplitHostPort(c.Server); err != nil {
		c.Server = net.JoinHostPort(c.Server, radiusDefaultPort)
	}
	if _, port, err := net.SplitHostPort(c.Server); err != nil {
		return RadiusConfig{}, errors.New("RADIUS 服务器地址格式应为 主机:端口")
	} else if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return RadiusConfig{}, errors.New("RADIUS 服务器地址格式应为 主机:端口")
	}
	return c, nil
}

// MfaEnabled 作为第二因素可用（已开启、已配置）。
// 与主认证共用同一台服务器时不提供：同一个目录密码会同时充当两个因素（保存设置时也会拒绝同时开启）
func (s *radiusService) MfaEnabled() bool {
	return PropertyService.Bool(PropMfaRadiusEnable) && !PropertyService.Bool(PropRadiusPrimary) &&
		PropertyService.String(PropRadiusServer, "") != ""
}

// PrimaryEnabled 作为主认证来源可用
func (s *radiusService) PrimaryEnabled() bool {
	return PropertyService.Bool(PropRadiusPrimary) && PropertyService.String(PropRadiusServer, "") != ""
}

// Authenticate 向 RADIUS 服务器验证用户名和密码（或动态口令）
func (s *radiusService) Authenticate(ctx context.Context, cfg RadiusConfig, username, password string) error {
	if username == "" || password == "" || len(password) > radiusMaxPasswordSize || len(username) > 200 {
		return ErrRadiusReject
	}
	secret := []byte(cfg.Secret)
	p := radius.New(radius.CodeAccessRequest, secret)
	// Message-Authenticator 放在第一个属性（RFC 3579；BlastRADIUS 缓解建议），值在其他属性写好后计算
	_ = rfc2869.MessageAuthenticator_Set(p, make([]byte, 16))
	if err := rfc2865.UserName_SetString(p, username); err != nil {
		return err
	}
	if cfg.CHAP {
		challenge := make([]byte, 16)
		if _, err := rand.Read(challenge); err != nil {
			return err
		}
		id := p.Identifier
		h := md5.New()
		h.Write([]byte{id})
		h.Write([]byte(password))
		h.Write(challenge)
		_ = rfc2865.CHAPPassword_Set(p, append([]byte{id}, h.Sum(nil)...))
		_ = rfc2865.CHAPChallenge_Set(p, challenge)
	} else if err := rfc2865.UserPassword_SetString(p, password); err != nil {
		return err
	}
	_ = rfc2865.NASIdentifier_SetString(p, cfg.NasID)
	_ = rfc2865.ServiceType_Set(p, rfc2865.ServiceType_Value_AuthenticateOnly)
	raw, err := p.MarshalBinary()
	if err != nil {
		return err
	}
	_ = rfc2869.MessageAuthenticator_Set(p, messageAuthenticator(raw, secret))

	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	client := &radius.Client{Retry: time.Second, MaxPacketErrors: 10}
	resp, err := client.Exchange(ctx, p, cfg.Server)
	if err != nil {
		return fmt.Errorf("连接 RADIUS 服务器失败：%w", err)
	}
	if err := verifyResponseMA(resp, p.Authenticator, secret, cfg.RequireMA); err != nil {
		return err
	}
	switch resp.Code {
	case radius.CodeAccessAccept:
		return nil
	case radius.CodeAccessChallenge:
		// 多轮质询（如先密码后令牌码）暂不支持
		return errors.New("RADIUS 服务器要求进一步质询，暂不支持")
	default:
		return ErrRadiusReject
	}
}

// messageAuthenticator HMAC-MD5(secret, 包)，计算时 Message-Authenticator 属性的值为 16 个 0
func messageAuthenticator(packet, secret []byte) []byte {
	m := hmac.New(md5.New, secret)
	m.Write(packet)
	return m.Sum(nil)
}

// verifyResponseMA 校验响应的 Message-Authenticator：用请求认证码代替响应认证码、属性值置 0 后计算
func verifyResponseMA(resp *radius.Packet, reqAuth [16]byte, secret []byte, require bool) error {
	got, err := rfc2869.MessageAuthenticator_Lookup(resp)
	if err != nil {
		if require {
			return errors.New("RADIUS 响应缺少 Message-Authenticator，已拒绝（可在设置中关闭此项检查）")
		}
		return nil
	}
	cp := &radius.Packet{Code: resp.Code, Identifier: resp.Identifier, Authenticator: reqAuth, Secret: secret}
	for _, avp := range resp.Attributes {
		v := avp.Attribute
		if avp.Type == rfc2869.MessageAuthenticator_Type {
			v = make([]byte, len(v))
		}
		cp.Attributes = append(cp.Attributes, &radius.AVP{Type: avp.Type, Attribute: v})
	}
	raw, err := cp.MarshalBinary()
	if err != nil {
		return err
	}
	if !hmac.Equal(got, messageAuthenticator(raw, secret)) {
		return errors.New("RADIUS 响应的 Message-Authenticator 校验失败")
	}
	return nil
}

// VerifyCode 作为第二因素：以本系统用户名和用户输入的动态口令向 RADIUS 验证
func (s *radiusService) VerifyCode(ctx context.Context, u *model.User, code string) error {
	// RADIUS 账号的登录密码本身就由 RADIUS 验证，不能再拿 RADIUS 作第二因素
	if !s.MfaEnabled() || u.Source == nt.SourceRadius {
		return errors.New("RADIUS 认证未开启")
	}
	cfg, err := s.LoadConfig()
	if err != nil {
		return err
	}
	return s.Authenticate(ctx, cfg, u.Username, code)
}

// Login 作为主认证来源：向 RADIUS 验证后按用户名映射账号。RADIUS 不返回稳定的唯一标识，
// 外部身份是 "radius" + 规范化后的用户名（与本地账号、其他来源的同名账号一样不能接管）
func (s *radiusService) Login(ctx context.Context, username, password string) (ExternalLogin, error) {
	if !s.PrimaryEnabled() {
		return ExternalLogin{}, errors.New("RADIUS 登录未开启")
	}
	name, err := normalizeExternalUsername(username)
	if err != nil {
		return ExternalLogin{}, err
	}
	cfg, err := s.LoadConfig()
	if err != nil {
		return ExternalLogin{}, err
	}
	if err := s.Authenticate(ctx, cfg, name, password); err != nil {
		return ExternalLogin{}, err
	}
	return ResolveExternalUser(ExternalIdentity{Source: nt.SourceRadius, Issuer: radiusIssuer, ID: usernameKey(name), Username: name},
		PropertyService.String(PropRadiusJIT, "false") == "true")
}

// VerifyUserPassword RADIUS 账号的登录密码（开启双因素、生成 API 令牌、内置 SSH 登录等再次验证密码的场合）
func (s *radiusService) VerifyUserPassword(ctx context.Context, u *model.User, password string) error {
	if !s.PrimaryEnabled() {
		return errors.New("RADIUS 登录未开启")
	}
	if u.ExternalIssuer != radiusIssuer {
		return ErrExternalIdentity
	}
	cfg, err := s.LoadConfig()
	if err != nil {
		return err
	}
	return s.Authenticate(ctx, cfg, u.Username, password)
}

func init() {
	registerEncryptedProperties(PropRadiusSecret)
}
