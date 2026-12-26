// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"next-terminal/server/branding"
	"next-terminal/server/common/nt"
	"next-terminal/server/env"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// 通行密钥（WebAuthn）：作为第二因素，或（管理员开启后）本地账号免密登录。
// RP ID 取外部访问地址的主机名，未设置时取本次请求的主机名；只接受该来源（origin）发起的签名。
// 浏览器不允许以 IP 地址作为 RP ID，必须以域名访问。

const (
	PropMfaWebauthnEnable    = "mfa-webauthn-enable"   // 允许登记通行密钥
	PropWebauthnPasswordless = "webauthn-passwordless" // 本地账号可用通行密钥免密登录
	webauthnTTL              = 5 * time.Minute
	webauthnMaxPerUser       = 10
)

// webauthnPending 进行中的登记或免密登录（服务端保存，浏览器只拿到随机键）
type webauthnPending struct {
	UserID  string
	Origin  string
	Session webauthn.SessionData
}

var WebauthnService = &webauthnService{pending: newOnceStore[webauthnPending](webauthnTTL, maxPendingLogins)}

type webauthnService struct {
	pending *onceStore[webauthnPending]
}

// webauthnUser 实现 webauthn.User
type webauthnUser struct {
	u     *model.User
	creds []webauthn.Credential
}

func (w *webauthnUser) WebAuthnID() []byte          { return []byte(w.u.ID) }
func (w *webauthnUser) WebAuthnName() string        { return w.u.Username }
func (w *webauthnUser) WebAuthnDisplayName() string { return firstNonEmpty(w.u.Nickname, w.u.Username) }
func (w *webauthnUser) WebAuthnCredentials() []webauthn.Credential {
	return w.creds
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// RegistrationEnabled 允许登记新的通行密钥
func (s *webauthnService) RegistrationEnabled() bool {
	return PropertyService.Bool(PropMfaWebauthnEnable)
}

// PasswordlessAvailable 登录页显示“使用通行密钥登录”
func (s *webauthnService) PasswordlessAvailable() bool {
	return s.RegistrationEnabled() && PropertyService.Bool(PropWebauthnPasswordless)
}

// RelyingParty 按外部访问地址（未设置时按本次请求的地址 requestOrigin）确定 RP ID 和允许的来源
func (s *webauthnService) RelyingParty(requestOrigin string) (*webauthn.WebAuthn, string, error) {
	origin := PropertyService.ExternalURL()
	if origin == "" {
		origin = requestOrigin
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return nil, "", errors.New("无法确定访问地址")
	}
	origin = u.Scheme + "://" + u.Host
	host := u.Hostname()
	if net.ParseIP(host) != nil {
		return nil, "", errors.New("通行密钥需要以域名访问本系统（浏览器不支持以 IP 地址使用通行密钥），请在系统设置中填写外部访问地址")
	}
	w, err := webauthn.New(&webauthn.Config{
		RPID:          host,
		RPDisplayName: branding.Name,
		RPOrigins:     []string{origin},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: webauthnTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: webauthnTTL},
		},
	})
	return w, origin, err
}

// credentialsOf 读取用户的通行密钥
func (s *webauthnService) credentialsOf(c context.Context, userID string) ([]model.WebauthnCredential, []webauthn.Credential, error) {
	var rows []model.WebauthnCredential
	if err := env.GetDB().WithContext(c).Where("user_id = ?", userID).Order("created asc").Find(&rows).Error; err != nil {
		return nil, nil, err
	}
	creds := make([]webauthn.Credential, 0, len(rows))
	for _, r := range rows {
		var cr webauthn.Credential
		if json.Unmarshal([]byte(r.Data), &cr) == nil {
			creds = append(creds, cr)
		}
	}
	return rows, creds, nil
}

// List 用户的通行密钥（名称、登记时间、最近使用时间）
func (s *webauthnService) List(userID string) ([]model.WebauthnCredential, error) {
	rows, _, err := s.credentialsOf(context.TODO(), userID)
	if rows == nil {
		rows = []model.WebauthnCredential{}
	}
	return rows, err
}

// Count 用户登记的通行密钥数
func (s *webauthnService) Count(userID string) int64 {
	var n int64
	env.GetDB().Model(&model.WebauthnCredential{}).Where("user_id = ?", userID).Count(&n)
	return n
}

// BeginRegistration 开始登记（调用方已验证登录密码）：返回浏览器 navigator.credentials.create 的参数和会话键
func (s *webauthnService) BeginRegistration(u *model.User, requestOrigin string) (*protocol.CredentialCreation, string, error) {
	if !s.RegistrationEnabled() {
		return nil, "", errors.New("通行密钥未开启")
	}
	if IsExternalUser(u) && u.Source != nt.SourceLdap && u.Source != nt.SourceRadius {
		return nil, "", errors.New("单点登录账号的多因素认证由身份提供方负责")
	}
	w, origin, err := s.RelyingParty(requestOrigin)
	if err != nil {
		return nil, "", err
	}
	_, creds, err := s.credentialsOf(context.TODO(), u.ID)
	if err != nil {
		return nil, "", err
	}
	if len(creds) >= webauthnMaxPerUser {
		return nil, "", errors.New("通行密钥数量已达上限")
	}
	wu := &webauthnUser{u: u, creds: creds}
	opts, session, err := w.BeginRegistration(wu,
		webauthn.WithExclusions(webauthn.Credentials(creds).CredentialDescriptors()),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationPreferred,
		}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
	)
	if err != nil {
		return nil, "", err
	}
	key, err := s.pending.Put(webauthnPending{UserID: u.ID, Origin: origin, Session: *session})
	return opts, key, err
}

// FinishRegistration 校验浏览器返回的凭证并保存
func (s *webauthnService) FinishRegistration(u *model.User, key, name string, response []byte, requestOrigin string) (model.WebauthnCredential, error) {
	p, ok := s.pending.Take(key)
	if !ok || p.UserID != u.ID {
		return model.WebauthnCredential{}, errors.New("登记已过期，请重试")
	}
	if !s.RegistrationEnabled() {
		return model.WebauthnCredential{}, errors.New("通行密钥未开启")
	}
	w, origin, err := s.RelyingParty(requestOrigin)
	if err != nil {
		return model.WebauthnCredential{}, err
	}
	if origin != p.Origin {
		return model.WebauthnCredential{}, errors.New("登记已过期，请重试")
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return model.WebauthnCredential{}, errors.New("通行密钥登记失败：浏览器返回的数据无效")
	}
	_, creds, err := s.credentialsOf(context.TODO(), u.ID)
	if err != nil {
		return model.WebauthnCredential{}, err
	}
	cred, err := w.CreateCredential(&webauthnUser{u: u, creds: creds}, p.Session, parsed)
	if err != nil {
		return model.WebauthnCredential{}, errors.New("通行密钥登记失败：签名校验未通过")
	}
	data, err := json.Marshal(cred)
	if err != nil {
		return model.WebauthnCredential{}, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "通行密钥"
	}
	if utf8.RuneCountInString(name) > 50 {
		name = string([]rune(name)[:50])
	}
	row := model.WebauthnCredential{
		ID:           utils.UUID(),
		UserID:       u.ID,
		CredentialID: base64.RawURLEncoding.EncodeToString(cred.ID),
		Name:         name,
		Data:         string(data),
		Created:      time.Now().UnixMilli(),
	}
	if err := env.GetDB().Create(&row).Error; err != nil {
		return model.WebauthnCredential{}, errors.New("该通行密钥已经登记过")
	}
	return row, nil
}

// Delete 删除用户自己的通行密钥
func (s *webauthnService) Delete(userID, id string) error {
	r := env.GetDB().Where("id = ? AND user_id = ?", id, userID).Delete(&model.WebauthnCredential{})
	if r.Error != nil {
		return r.Error
	}
	if r.RowsAffected == 0 {
		return errors.New("通行密钥不存在")
	}
	return nil
}

// DeleteByUser 删除用户的全部通行密钥（管理员重置多因素认证、删除用户时）
func (s *webauthnService) DeleteByUser(userID string) error {
	return env.GetDB().Where("user_id = ?", userID).Delete(&model.WebauthnCredential{}).Error
}

// BeginLogin 第二因素：生成断言参数（只允许该用户登记过的凭证），会话由调用方保存在登录凭据里
func (s *webauthnService) BeginLogin(u *model.User, requestOrigin string) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	w, _, err := s.RelyingParty(requestOrigin)
	if err != nil {
		return nil, nil, err
	}
	_, creds, err := s.credentialsOf(context.TODO(), u.ID)
	if err != nil {
		return nil, nil, err
	}
	if len(creds) == 0 {
		return nil, nil, errors.New("没有登记通行密钥")
	}
	return w.BeginLogin(&webauthnUser{u: u, creds: creds}, webauthn.WithUserVerification(protocol.VerificationPreferred))
}

// FinishLogin 第二因素：校验断言（签名、challenge、来源、签名计数）
func (s *webauthnService) FinishLogin(u *model.User, session webauthn.SessionData, response []byte, requestOrigin string) error {
	w, _, err := s.RelyingParty(requestOrigin)
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return errors.New("通行密钥验证失败")
	}
	_, creds, err := s.credentialsOf(context.TODO(), u.ID)
	if err != nil {
		return err
	}
	cred, err := w.ValidateLogin(&webauthnUser{u: u, creds: creds}, session, parsed)
	if err != nil {
		return errors.New("通行密钥验证失败")
	}
	return s.afterUse(cred)
}

// afterUse 签名计数回退说明凭证可能被复制，拒绝；否则保存新的计数和最近使用时间
func (s *webauthnService) afterUse(cred *webauthn.Credential) error {
	if cred.Authenticator.CloneWarning {
		return errors.New("通行密钥的签名计数异常，可能已被复制，已拒绝")
	}
	data, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	return env.GetDB().Model(&model.WebauthnCredential{}).Where("credential_id = ?", base64.RawURLEncoding.EncodeToString(cred.ID)).
		Updates(map[string]any{"data": string(data), "last_used": time.Now().UnixMilli()}).Error
}

// BeginPasswordless 免密登录：生成不指定用户的断言参数（可发现凭证，要求用户验证），返回会话键
func (s *webauthnService) BeginPasswordless(requestOrigin string) (*protocol.CredentialAssertion, string, error) {
	if !s.PasswordlessAvailable() {
		return nil, "", errors.New("通行密钥登录未开启")
	}
	w, origin, err := s.RelyingParty(requestOrigin)
	if err != nil {
		return nil, "", err
	}
	opts, session, err := w.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", err
	}
	key, err := s.pending.Put(webauthnPending{Origin: origin, Session: *session})
	return opts, key, err
}

// FinishPasswordless 免密登录：按凭证里的用户标识找到账号，只接受本地账号；要求用户验证（PIN / 生物识别），
// 因此通行密钥本身即满足多因素认证
func (s *webauthnService) FinishPasswordless(key string, response []byte, requestOrigin string) (model.User, error) {
	p, ok := s.pending.Take(key)
	if !ok {
		return model.User{}, errors.New("登录请求已过期，请重试")
	}
	if !s.PasswordlessAvailable() {
		return model.User{}, errors.New("通行密钥登录未开启")
	}
	w, origin, err := s.RelyingParty(requestOrigin)
	if err != nil {
		return model.User{}, err
	}
	if origin != p.Origin {
		return model.User{}, errors.New("登录请求已过期，请重试")
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return model.User{}, errors.New("通行密钥验证失败")
	}
	var found model.User
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		u, err := repository.UserRepository.FindById(context.TODO(), string(userHandle))
		if err != nil {
			return nil, errors.New("unknown user")
		}
		if IsExternalUser(&u) {
			return nil, errors.New("external user")
		}
		_, creds, err := s.credentialsOf(context.TODO(), u.ID)
		if err != nil {
			return nil, err
		}
		found = u
		return &webauthnUser{u: &found, creds: creds}, nil
	}
	_, cred, err := w.ValidatePasskeyLogin(handler, p.Session, parsed)
	if err != nil || found.ID == "" {
		return model.User{}, errors.New("通行密钥验证失败")
	}
	// 本次断言必须验证了用户（凭证记录上的 UV 标志是锁存值，不能代表本次）
	if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		return model.User{}, errors.New("通行密钥验证失败：需要验证 PIN 或生物识别")
	}
	if err := s.afterUse(cred); err != nil {
		return model.User{}, err
	}
	return found, nil
}
