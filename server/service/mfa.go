// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/model"
	"next-terminal/server/repository"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	gocache "github.com/patrickmn/go-cache"
)

// 多因素认证策略。方式：
//   - totp：身份验证器（用户在个人中心自行开启）；
//   - webauthn：通行密钥（用户在个人中心登记）；
//   - sms：短信验证码，发往管理员设置或用户验证过的手机号；
//   - radius：动态口令，以本系统用户名向 RADIUS 服务器验证。
//
// 哪些账号必须通过多因素认证：
//   - 用户自己开启了身份验证器或登记了通行密钥：总是要求（任何策略变化都不会让它失效）；
//   - 管理员的强制策略（mfa-enforce：off / all / selected，selected 按角色、用户组）覆盖的账号。
//     被覆盖但没有任何可用方式的账号登录后只能进入个人中心登记（restricted 令牌，见 NeedsSetup）。
// 登录时可选的方式 = 用户已开启的身份验证器、通行密钥 + 管理员开启的短信（账号有手机号）、RADIUS。
// 通过 OIDC、企业微信、钉钉、飞书在网页登录的账号由身份提供方负责多因素认证，不受本地策略约束；
// 它们用公钥登录内置 SSH 时不经过身份提供方，仍按本地策略要求第二因素（见 mfaScope）。
//
// 登记与修改验证方式：
//   - 首次登记（账号还没有任何可用方式）只需验证登录密码：被强制的账号拿到受限令牌后要能自行完成设置。
//     因此只知道密码的人也能抢先为未设置的账号登记自己的方式，这是有意的取舍（管理员可先为用户设置手机号）；
//   - 已有可用方式后，登记 / 删除通行密钥、修改 / 清除手机号除密码外还要通过一次第二因素（StepUpVerify）。
// 管理员关闭通行密钥后，已登记的通行密钥仍可作为第二因素使用。

// 多因素认证方式
const (
	MfaTOTP     = "totp"
	MfaSMS      = "sms"
	MfaRadius   = "radius"
	MfaWebauthn = "webauthn"
)

// 策略配置项
const (
	PropMfaEnforce       = "mfa-enforce" // off | all | selected
	PropMfaEnforceRoles  = "mfa-enforce-roles"
	PropMfaEnforceGroups = "mfa-enforce-groups"
	PropMfaSmsEnable     = "mfa-sms-enable"
)

const (
	mfaTicketTTL = 5 * time.Minute
	// 每张登录凭据、每个短信验证码最多尝试的次数
	mfaMaxAttempts = 5
	mfaMaxPending  = 10000
)

var (
	ErrMfaTicket   = errors.New("验证已过期，请重新登录")
	ErrMfaCode     = errors.New("验证码不正确")
	ErrMfaMethod   = errors.New("不支持该验证方式")
	ErrMfaTooMany  = errors.New("尝试次数过多，请重新登录")
	ErrSmsTooOften = errors.New("短信发送过于频繁，请稍后再试")
)

// MfaChallenge 一次多因素验证的服务端状态：短信验证码摘要、通行密钥断言会话、尝试次数
type MfaChallenge struct {
	UserID     string
	Attempts   int
	SmsHash    [32]byte
	SmsExpires time.Time
	Webauthn   *webauthn.SessionData
}

// MfaTicket 密码校验通过、等待第二因素的登录（服务端保存，浏览器只拿到随机凭据）
type MfaTicket struct {
	MfaChallenge
	LoginName string // 登录时输入的用户名（失败计数的键）
	Remember  bool
	Note      string
	IP        string
	Expires   time.Time
}

var MfaService = &mfaService{
	tickets:       map[string]*MfaTicket{},
	stepUps:       gocache.New(mfaTicketTTL, 10*time.Minute),
	rate:          gocache.New(time.Hour, 10*time.Minute),
	enforcedCache: gocache.New(enforcedTTL, time.Minute),
	now:           time.Now,
	sms:           smsService,
}

type mfaService struct {
	mu      sync.Mutex
	tickets map[string]*MfaTicket
	// 已登录用户的二次验证（生成 API 令牌等）：按用户 ID 保存
	stepUps       *gocache.Cache
	rate          *gocache.Cache
	enforcedCache *gocache.Cache
	now           func() time.Time
	sms           *smsSender
}

// ── 策略 ──

func hasTOTP(u *model.User) bool { return u.TOTPSecret != "" && u.TOTPSecret != "-" }

// IdpManaged 由 OIDC、企业微信、钉钉、飞书负责认证（含多因素认证）的账号
func IdpManaged(u *model.User) bool {
	switch u.Source {
	case nt.SourceOidc, nt.SourceWecom, nt.SourceDingtalk, nt.SourceFeishu:
		return true
	}
	return false
}

// mfaScope 网页登录时单点登录账号由身份提供方负责多因素认证；内置 SSH 的公钥登录不经过身份提供方，
// 不享受这个豁免：账号开启了身份验证器或被强制策略覆盖时同样要求第二因素
type mfaScope int

const (
	scopeWeb mfaScope = iota
	scopeTerminal
)

func exempt(u *model.User, scope mfaScope) bool { return scope == scopeWeb && IdpManaged(u) }

// SmsAvailable 短信验证码可用
func (s *mfaService) SmsAvailable() bool {
	return PropertyService.Bool(PropMfaSmsEnable)
}

func splitIDs(v string) []string {
	var out []string
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// enforcedTTL 强制策略的判断结果按（用户、策略内容）缓存的时间：鉴权中间件每个请求都要判断，
// 避免每次都查角色和用户组。策略本身变化立即生效；调整用户的角色、用户组最多延迟这么久
const enforcedTTL = 15 * time.Second

// EnforcedBy 按给定策略判断是否覆盖该账号（不缓存；保存策略前预览用）
func (s *mfaService) EnforcedBy(u *model.User, mode string, roles, groups []string) bool {
	switch mode {
	case "all":
		return true
	case "selected":
		if len(roles) > 0 {
			refs, _ := repository.UserRoleRefRepository.FindByUserId(context.TODO(), u.ID)
			for _, r := range refs {
				if slices.Contains(roles, r.RoleId) {
					return true
				}
			}
		}
		if len(groups) > 0 {
			ids, _ := repository.UserGroupMemberRepository.FindUserGroupIdsByUserId(context.TODO(), u.ID)
			for _, g := range ids {
				if slices.Contains(groups, g) {
					return true
				}
			}
		}
	}
	return false
}

func (s *mfaService) enforced(u *model.User, scope mfaScope) bool {
	if exempt(u, scope) {
		return false
	}
	mode := PropertyService.String(PropMfaEnforce, "off")
	if mode != "all" && mode != "selected" {
		return false
	}
	roles, groups := PropertyService.String(PropMfaEnforceRoles, ""), PropertyService.String(PropMfaEnforceGroups, "")
	key := u.ID + "\x00" + mode + "\x00" + roles + "\x00" + groups
	if v, ok := s.enforcedCache.Get(key); ok {
		return v.(bool)
	}
	r := s.EnforcedBy(u, mode, splitIDs(roles), splitIDs(groups))
	s.enforcedCache.SetDefault(key, r)
	return r
}

// Enforced 管理员策略要求该账号通过多因素认证（网页登录）
func (s *mfaService) Enforced(u *model.User) bool { return s.enforced(u, scopeWeb) }

func (s *mfaService) methods(u *model.User, scope mfaScope, enforced bool) []string {
	if exempt(u, scope) {
		return nil
	}
	var m []string
	if WebauthnService.Count(u.ID) > 0 {
		m = append(m, MfaWebauthn)
	}
	if hasTOTP(u) {
		m = append(m, MfaTOTP)
	}
	// 短信、RADIUS 由管理员统一提供：账号被强制策略覆盖，或用户已自行开启了其他方式时可选
	if enforced || len(m) > 0 {
		if u.Phone != "" && s.SmsAvailable() {
			m = append(m, MfaSMS)
		}
		// RADIUS 账号的密码已经由 RADIUS 验证，不能再用 RADIUS 作第二因素
		if RadiusService.MfaEnabled() && u.Source != nt.SourceRadius {
			m = append(m, MfaRadius)
		}
	}
	return m
}

// Methods 该账号网页登录时可选的验证方式（按推荐顺序）
func (s *mfaService) Methods(u *model.User) []string {
	return s.methods(u, scopeWeb, s.Enforced(u))
}

// TerminalMethods 内置 SSH 可选的验证方式（不含通行密钥，终端里无法使用）
func (s *mfaService) TerminalMethods(u *model.User) []string {
	var out []string
	for _, m := range s.methods(u, scopeTerminal, s.enforced(u, scopeTerminal)) {
		if m != MfaWebauthn {
			out = append(out, m)
		}
	}
	return out
}

func (s *mfaService) required(u *model.User, scope mfaScope) bool {
	if exempt(u, scope) {
		return false
	}
	return hasTOTP(u) || WebauthnService.Count(u.ID) > 0 || s.enforced(u, scope)
}

// Required 网页登录时必须通过多因素认证
func (s *mfaService) Required(u *model.User) bool { return s.required(u, scopeWeb) }

// TerminalRequired 内置 SSH 登录（密码或公钥）时必须通过多因素认证
func (s *mfaService) TerminalRequired(u *model.User) bool { return s.required(u, scopeTerminal) }

// NeedsSetup 被强制策略覆盖、但没有任何可用的验证方式：登录后只能进入个人中心登记
func (s *mfaService) NeedsSetup(u *model.User) bool {
	e := s.Enforced(u)
	return e && len(s.methods(u, scopeWeb, e)) == 0
}

// NeedsSetupUnder 按给定策略（尚未保存）判断该账号是否会被要求先登记验证方式：管理员保存策略前确认用
func (s *mfaService) NeedsSetupUnder(u *model.User, mode string, roles, groups []string) bool {
	if exempt(u, scopeWeb) {
		return false
	}
	e := s.EnforcedBy(u, mode, roles, groups)
	return e && len(s.methods(u, scopeWeb, e)) == 0
}

// ── 登录凭据 ──

// NewTicket 密码校验通过后签发等待第二因素的凭据
func (s *mfaService) NewTicket(u *model.User, loginName string, remember bool, note, ip string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if len(s.tickets) >= mfaMaxPending {
		for k, t := range s.tickets {
			if now.After(t.Expires) {
				delete(s.tickets, k)
			}
		}
		if len(s.tickets) >= mfaMaxPending {
			return "", errors.New("登录请求过多，请稍后再试")
		}
	}
	key := NewToken()
	s.tickets[key] = &MfaTicket{MfaChallenge: MfaChallenge{UserID: u.ID}, LoginName: loginName, Remember: remember, Note: note, IP: ip, Expires: now.Add(mfaTicketTTL)}
	return key, nil
}

// withTicket 在锁内取出凭据交给 fn 读写（fn 只做内存操作，不能有网络或数据库访问）；
// 凭据过期、来源 IP 不同或不存在返回 ErrMfaTicket
func (s *mfaService) withTicket(key, ip string, fn func(t *MfaTicket) error) error {
	if len(key) != 64 {
		return ErrMfaTicket
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[key]
	if !ok || s.now().After(t.Expires) || t.IP != ip {
		if ok && s.now().After(t.Expires) {
			delete(s.tickets, key)
		}
		return ErrMfaTicket
	}
	return fn(t)
}

// Ticket 读取凭据（只读副本）
func (s *mfaService) Ticket(key, ip string) (MfaTicket, error) {
	var out MfaTicket
	err := s.withTicket(key, ip, func(t *MfaTicket) error { out = *t; return nil })
	return out, err
}

// DropTicket 作废凭据
func (s *mfaService) DropTicket(key string) {
	s.mu.Lock()
	delete(s.tickets, key)
	s.mu.Unlock()
}

// ── 限流 ──

// rateHit 计数并判断是否超过 limit（窗口内）；超过返回 false
func (s *mfaService) rateHit(key string, limit int, window time.Duration) bool {
	if err := s.rate.Add(key, 1, window); err == nil {
		return true
	}
	n, err := s.rate.IncrementInt(key, 1)
	return err == nil && n <= limit
}

// ── 发送与校验 ──
// 锁只保护内存状态：短信发送、RADIUS 校验、数据库读写都在锁外进行，一台慢的 RADIUS 或短信服务
// 不会拖住其他用户的登录。尝试次数在校验前于锁内预留，并发请求不能绕过次数上限。

func randomCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

func smsHash(userID, code string) [32]byte {
	return sha256.Sum256([]byte("sms\x00" + userID + "\x00" + code))
}

// smsSent 发出的验证码（只保存摘要）
type smsSent struct {
	hash    [32]byte
	expires time.Time
}

// sendSms 生成验证码并发送（不持有任何锁）。限流：同一号码 60 秒 1 条；同一账号、同一号码每小时 10 条；同一来源 IP 每小时 30 条
func (s *mfaService) sendSms(ctx context.Context, u *model.User, phone, ip string) (smsSent, error) {
	if !s.SmsAvailable() {
		return smsSent{}, errors.New("短信验证未开启")
	}
	if phone == "" {
		return smsSent{}, errors.New("账号没有设置手机号")
	}
	cfg, err := LoadSmsConfig()
	if err != nil {
		return smsSent{}, err
	}
	// 每分钟的限制按号码计：修改手机号时要先给旧号码发二次验证码，再给新号码发验证码
	if !s.rateHit("sms-min-phone:"+phone, 1, time.Minute) {
		return smsSent{}, ErrSmsTooOften
	}
	if !s.rateHit("sms-hour-user:"+u.ID, 10, time.Hour) || !s.rateHit("sms-hour-phone:"+phone, 10, time.Hour) || !s.rateHit("sms-hour-ip:"+ip, 30, time.Hour) {
		return smsSent{}, ErrSmsTooOften
	}
	code := randomCode()
	if err := s.sms.Send(ctx, cfg, phone, code); err != nil {
		return smsSent{}, err
	}
	ttl := time.Duration(PropertyService.Int(PropSmsCodeTTL, 5, 1, 30)) * time.Minute
	return smsSent{hash: smsHash(u.ID+"\x00"+phone, code), expires: s.now().Add(ttl)}, nil
}

func (ch *MfaChallenge) setSms(v smsSent) { ch.SmsHash, ch.SmsExpires = v.hash, v.expires }

// smsMatches 校验短信验证码（常量时间比较）
func (s *mfaService) smsMatches(hash [32]byte, expires time.Time, u *model.User, phone, code string) error {
	if expires.IsZero() || s.now().After(expires) {
		return errors.New("短信验证码已过期，请重新发送")
	}
	want := smsHash(u.ID+"\x00"+phone, strings.TrimSpace(code))
	if subtle.ConstantTimeCompare(want[:], hash[:]) != 1 {
		return ErrMfaCode
	}
	return nil
}

// checkSms 校验 ch 里的短信验证码；成功后验证码作废（调用方持有保护 ch 的锁）
func (s *mfaService) checkSms(ch *MfaChallenge, u *model.User, phone, code string) error {
	if err := s.smsMatches(ch.SmsHash, ch.SmsExpires, u, phone, code); err != nil {
		return err
	}
	ch.SmsExpires = time.Time{}
	return nil
}

// MfaProof 用户提交的第二因素
type MfaProof struct {
	Method    string `json:"method"`
	Code      string `json:"code"`
	Assertion []byte `json:"-"` // 通行密钥断言（浏览器 PublicKeyCredential 的 JSON）
}

// mfaAttempt 在锁内预留的一次尝试：校验所需的挑战状态快照
type mfaAttempt struct {
	smsHash    [32]byte
	smsExpires time.Time
	session    *webauthn.SessionData
}

// reserve 计入一次尝试并取出校验所需的状态（调用方持有保护 ch 的锁）。通行密钥会话只能用一次
func (s *mfaService) reserve(ch *MfaChallenge, p MfaProof) (mfaAttempt, error) {
	if ch.Attempts >= mfaMaxAttempts {
		return mfaAttempt{}, ErrMfaTooMany
	}
	ch.Attempts++
	a := mfaAttempt{smsHash: ch.SmsHash, smsExpires: ch.SmsExpires}
	if p.Method == MfaWebauthn {
		a.session, ch.Webauthn = ch.Webauthn, nil
	}
	return a, nil
}

// check 按方式校验（不持有锁）
func (s *mfaService) check(ctx context.Context, a mfaAttempt, u *model.User, p MfaProof, origin string) error {
	if len(p.Code) > 128 {
		return ErrMfaCode
	}
	switch p.Method {
	case MfaTOTP:
		if !common.ValidateOnce(u.ID, strings.TrimSpace(p.Code), u.TOTPSecret) {
			return ErrMfaCode
		}
	case MfaSMS:
		return s.smsMatches(a.smsHash, a.smsExpires, u, u.Phone, p.Code)
	case MfaRadius:
		if err := RadiusService.VerifyCode(ctx, u, strings.TrimSpace(p.Code)); err != nil {
			if errors.Is(err, ErrRadiusReject) {
				return ErrMfaCode
			}
			return err
		}
	case MfaWebauthn:
		if a.session == nil {
			return errors.New("请先发起通行密钥验证")
		}
		return WebauthnService.FinishLogin(u, *a.session, p.Assertion, origin)
	default:
		return ErrMfaMethod
	}
	return nil
}

// commitSms 短信验证码校验通过后在锁内作废；已被并发请求用掉时返回 ErrMfaCode
func commitSms(ch *MfaChallenge, a mfaAttempt) error {
	if ch.SmsHash != a.smsHash || ch.SmsExpires.IsZero() {
		return ErrMfaCode
	}
	ch.SmsExpires = time.Time{}
	return nil
}

// ── 登录（凭据） ──

func (s *mfaService) ticketUser(userID string) (model.User, error) {
	u, err := repository.UserRepository.FindById(context.TODO(), userID)
	if err != nil || u.Status == nt.StatusDisabled {
		return model.User{}, ErrMfaTicket
	}
	return u, nil
}

// TicketSendSms 登录第二步发送短信验证码，返回打码后的号码
func (s *mfaService) TicketSendSms(ctx context.Context, key, ip string) (string, error) {
	t, err := s.Ticket(key, ip)
	if err != nil {
		return "", err
	}
	u, err := s.ticketUser(t.UserID)
	if err != nil {
		return "", err
	}
	if !slices.Contains(s.Methods(&u), MfaSMS) {
		return "", ErrMfaMethod
	}
	sent, err := s.sendSms(ctx, &u, u.Phone, ip)
	if err != nil {
		return "", err
	}
	return MaskPhone(u.Phone), s.withTicket(key, ip, func(t *MfaTicket) error { t.setSms(sent); return nil })
}

// TicketBeginWebauthn 登录第二步发起通行密钥验证
func (s *mfaService) TicketBeginWebauthn(key, ip, origin string) (*protocol.CredentialAssertion, error) {
	t, err := s.Ticket(key, ip)
	if err != nil {
		return nil, err
	}
	u, err := s.ticketUser(t.UserID)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(s.Methods(&u), MfaWebauthn) {
		return nil, ErrMfaMethod
	}
	opts, session, err := WebauthnService.BeginLogin(&u, origin)
	if err != nil {
		return nil, err
	}
	return opts, s.withTicket(key, ip, func(t *MfaTicket) error { t.Webauthn = session; return nil })
}

// TicketVerify 校验第二因素；成功后凭据作废并返回账号。达到尝试上限时凭据作废
func (s *mfaService) TicketVerify(ctx context.Context, key, ip string, p MfaProof, origin string) (MfaTicket, model.User, error) {
	ticket, err := s.Ticket(key, ip)
	if err != nil {
		return ticket, model.User{}, err
	}
	u, err := s.ticketUser(ticket.UserID)
	if err != nil {
		s.DropTicket(key)
		return ticket, model.User{}, err
	}
	if !slices.Contains(s.Methods(&u), p.Method) {
		return ticket, u, ErrMfaMethod
	}
	var a mfaAttempt
	if err := s.withTicket(key, ip, func(t *MfaTicket) error {
		var err error
		a, err = s.reserve(&t.MfaChallenge, p)
		return err
	}); err != nil {
		if errors.Is(err, ErrMfaTooMany) {
			s.DropTicket(key)
		}
		return ticket, u, err
	}
	err = s.check(ctx, a, &u, p, origin)
	// 结果在锁内记录：成功时凭据作废（已被并发请求用掉则失败），失败时用尽次数也作废
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[key]
	if !ok {
		return ticket, u, ErrMfaTicket
	}
	ticket = *t
	if err == nil && p.Method == MfaSMS {
		err = commitSms(&t.MfaChallenge, a)
	}
	if err == nil || t.Attempts >= mfaMaxAttempts {
		delete(s.tickets, key)
	}
	return ticket, u, err
}

// ── 已登录用户的二次验证 ──
// 状态按用户 ID 保存 5 分钟（自首次使用起）。尝试次数用尽后状态保留到过期，期间不能再验证；
// 每次校验同时计入与登录相同的失败计数（LoginGuard，来源 IP + 用户名），被锁定时直接拒绝。

// ErrMfaLocked 失败次数过多（与登录锁定共用计数）
var ErrMfaLocked = errors.New("登录失败次数过多，请等待5分钟后再试")

var stepUpMu sync.Mutex

func (s *mfaService) stepUp(userID string) *MfaChallenge {
	if v, ok := s.stepUps.Get(userID); ok {
		return v.(*MfaChallenge)
	}
	ch := &MfaChallenge{UserID: userID}
	s.stepUps.SetDefault(userID, ch)
	return ch
}

func (s *mfaService) stepUpSendSms(ctx context.Context, u *model.User, ip string, scope mfaScope) (string, error) {
	if !slices.Contains(s.methods(u, scope, s.enforced(u, scope)), MfaSMS) {
		return "", ErrMfaMethod
	}
	sent, err := s.sendSms(ctx, u, u.Phone, ip)
	if err != nil {
		return "", err
	}
	stepUpMu.Lock()
	s.stepUp(u.ID).setSms(sent)
	stepUpMu.Unlock()
	return MaskPhone(u.Phone), nil
}

// StepUpSendSms 已登录用户请求短信验证码（生成 API 令牌等需要二次验证的操作）
func (s *mfaService) StepUpSendSms(ctx context.Context, u *model.User, ip string) (string, error) {
	return s.stepUpSendSms(ctx, u, ip, scopeWeb)
}

// TerminalSendSms 内置 SSH 登录时发送短信验证码
func (s *mfaService) TerminalSendSms(ctx context.Context, u *model.User, ip string) (string, error) {
	return s.stepUpSendSms(ctx, u, ip, scopeTerminal)
}

// StepUpBeginWebauthn 已登录用户发起通行密钥验证
func (s *mfaService) StepUpBeginWebauthn(u *model.User, origin string) (*protocol.CredentialAssertion, error) {
	if !slices.Contains(s.Methods(u), MfaWebauthn) {
		return nil, ErrMfaMethod
	}
	opts, session, err := WebauthnService.BeginLogin(u, origin)
	if err != nil {
		return nil, err
	}
	stepUpMu.Lock()
	s.stepUp(u.ID).Webauthn = session
	stepUpMu.Unlock()
	return opts, nil
}

func (s *mfaService) stepUpVerify(ctx context.Context, u *model.User, p MfaProof, origin, ip string, scope mfaScope) error {
	if !slices.Contains(s.methods(u, scope, s.enforced(u, scope)), p.Method) {
		return ErrMfaMethod
	}
	if !LoginGuard.Begin(ip, u.Username) {
		return ErrMfaLocked
	}
	stepUpMu.Lock()
	ch := s.stepUp(u.ID)
	a, err := s.reserve(ch, p)
	stepUpMu.Unlock()
	if err == nil {
		err = s.check(ctx, a, u, p, origin)
	}
	if err == nil {
		stepUpMu.Lock()
		if p.Method == MfaSMS {
			err = commitSms(ch, a)
		}
		if err == nil {
			s.stepUps.Delete(u.ID)
		}
		stepUpMu.Unlock()
	}
	if err == nil {
		LoginGuard.Reset(ip, u.Username)
	}
	return err
}

// StepUpVerify 校验已登录用户的第二因素；成功后清除状态
func (s *mfaService) StepUpVerify(ctx context.Context, u *model.User, p MfaProof, origin, ip string) error {
	return s.stepUpVerify(ctx, u, p, origin, ip, scopeWeb)
}

// TerminalVerify 校验内置 SSH 登录的第二因素
func (s *mfaService) TerminalVerify(ctx context.Context, u *model.User, p MfaProof, ip string) error {
	return s.stepUpVerify(ctx, u, p, "", ip, scopeTerminal)
}

// ── 修改手机号（个人中心：验证码发往新号码） ──

type phoneChange struct {
	MfaChallenge
	Phone string
}

var phoneChanges = gocache.New(10*time.Minute, 20*time.Minute)

// SendPhoneCode 向新号码发送验证码
func (s *mfaService) SendPhoneCode(ctx context.Context, u *model.User, phone, ip string) error {
	sent, err := s.sendSms(ctx, u, phone, ip)
	if err != nil {
		return err
	}
	pc := &phoneChange{MfaChallenge: MfaChallenge{UserID: u.ID}, Phone: phone}
	pc.setSms(sent)
	stepUpMu.Lock()
	phoneChanges.SetDefault(u.ID, pc)
	stepUpMu.Unlock()
	return nil
}

// ConfirmPhone 核对新号码收到的验证码并保存
func (s *mfaService) ConfirmPhone(u *model.User, phone, code string) error {
	stepUpMu.Lock()
	v, ok := phoneChanges.Get(u.ID)
	if !ok {
		stepUpMu.Unlock()
		return errors.New("验证码已过期，请重新发送")
	}
	pc := v.(*phoneChange)
	if pc.Phone != phone {
		stepUpMu.Unlock()
		return errors.New("手机号与接收验证码的号码不一致")
	}
	if pc.Attempts >= mfaMaxAttempts {
		stepUpMu.Unlock()
		return ErrMfaTooMany
	}
	pc.Attempts++
	err := s.checkSms(&pc.MfaChallenge, u, phone, code)
	if err == nil {
		phoneChanges.Delete(u.ID)
	}
	stepUpMu.Unlock()
	if err != nil {
		return err
	}
	return SetUserPhone(u.ID, phone)
}

// SetUserPhone 保存手机号（空值清除）
func SetUserPhone(userID, phone string) error {
	return repository.UserRepository.UpdatePhone(context.TODO(), userID, phone)
}

func init() {
	defaultProperties[PropMfaEnforce] = "off"
}
