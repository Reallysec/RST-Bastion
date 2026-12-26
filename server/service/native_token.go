// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"strings"
	"sync"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/config"
	"next-terminal/server/dto"
	"next-terminal/server/global/cache"
	"next-terminal/server/model"
	"next-terminal/server/repository"
)

// 原生客户端连接令牌。
//
// 用户在「我的资产」为某个资产、某个账号签发一个短期令牌，用本地 OpenSSH / PuTTY / WinSCP 等
// 连接内置 SSH 服务：用户名是令牌 ID（rst_ + 16 位十六进制），密码是随机口令。内置 SSH 认出令牌后
// 跳过菜单直接接入该资产的该账号，录像、命令过滤、文件日志与会话记录和内置 SSH 原有路径一致。
//
// 令牌只保存在内存中（重启即失效），口令只存 SHA-256，比较用常量时间。签发时检查授权与账号；
// 每次连接时重新检查用户状态、登录策略（按客户端 IP）、改密要求、授权与账号（创建会话时按网页接入的同一套规则）
// 以及多因素认证与网页登录会话：需要多因素认证的用户签发时必须通过与生成 API 令牌相同的二次验证（任一已登记方式），
// 令牌绑定签发它的网页登录会话，该会话退出或过期后令牌不能再连接。
const (
	NativeTokenPrefix = "rst_"
	// NativeTokenTTL 令牌有效期：过期后不能再打开新会话（进行中的会话不受影响，受连接空闲超时与最长时长约束）
	NativeTokenTTL = 10 * time.Minute
	// nativeTokenMaxFailures 口令错误达到次数后令牌作废
	nativeTokenMaxFailures = 5
	// nativeTokensPerUser 每个用户同时有效的令牌数上限，超出时作废最早的
	nativeTokensPerUser = 20
)

// NativeProtocolSSH / NativeProtocolSFTP 令牌只能用于签发时选择的一种用法：终端或文件传输
const (
	NativeProtocolSSH  = "ssh"
	NativeProtocolSFTP = "sftp"
)

// nativeTokenMaxUses 一个令牌最多建立的连接数：WinSCP、FileZilla 会同时开多条 SFTP 连接
func nativeTokenMaxUses(protocol string) int {
	if protocol == NativeProtocolSFTP {
		return 10
	}
	return 5
}

// NativeToken 签发给某个用户、限定资产、账号与用法的连接令牌
type NativeToken struct {
	ID        string
	OrgId     string // 签发时所在组织（资产所属组织），连接时在该组织内建会话
	UserId    string
	AssetId   string
	AccountId string
	Protocol  string
	Expires   time.Time
	MaxUses   int
	// MfaMethod / MfaAt 签发时通过的二次验证方式与时间（不需要多因素认证时为空）
	MfaMethod string
	MfaAt     time.Time
	// loginToken 签发令牌的网页登录令牌：连接时该登录会话必须仍然有效（退出、过期、被踢下线后令牌失效）
	loginToken string

	secretHash [32]byte
	uses       int
	failures   int
	created    time.Time
}

type nativeTokenStore struct {
	mu sync.Mutex
	m  map[string]*NativeToken
	// 经令牌认证的在线连接：作废令牌或用户凭证失效时关闭
	live map[*nativeLive]struct{}
}

// nativeLive 一条经令牌认证的在线连接
type nativeLive struct {
	tokenId, userId, loginToken string
	closer                      io.Closer
}

var NativeTokenService = newNativeTokenStore()

func newNativeTokenStore() *nativeTokenStore {
	return &nativeTokenStore{m: map[string]*NativeToken{}, live: map[*nativeLive]struct{}{}}
}

const nativeSecretAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

func nativeRandomSecret(n int) (string, error) {
	b := make([]byte, n)
	max := big.NewInt(int64(len(nativeSecretAlphabet)))
	for i := range b {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b[i] = nativeSecretAlphabet[v.Int64()]
	}
	return string(b), nil
}

// IsNativeTokenName 用户名是否是令牌的格式（不代表令牌存在）
func IsNativeTokenName(name string) bool {
	if len(name) != len(NativeTokenPrefix)+16 || !strings.HasPrefix(name, NativeTokenPrefix) {
		return false
	}
	_, err := hex.DecodeString(name[len(NativeTokenPrefix):])
	return err == nil
}

// NativeIssueInput 签发请求
type NativeIssueInput struct {
	AssetId   string
	AccountId string
	Protocol  string
	ClientIP  string
	// LoginToken 发起请求的网页登录令牌：只接受交互式登录（LoginToken），API 访问令牌不经过多因素认证与登录审批
	LoginToken string
	// MfaMethod 本次请求已通过的二次验证方式（由 api 层 stepUpCheck 校验），不需要多因素认证时为空
	MfaMethod string
}

// NativeIssued 签发结果：口令只在这里返回一次
type NativeIssued struct {
	Username  string          `json:"username"`
	Secret    string          `json:"secret"`
	Protocol  string          `json:"protocol"`
	Host      string          `json:"host"`
	Port      int             `json:"port"`
	ExpiresAt common.JsonTime `json:"expiresAt"`
	// ExpiresIn 剩余秒数（浏览器按收到响应的时刻倒计时，不受两端时区影响）
	ExpiresIn int    `json:"expiresIn"`
	MaxUses   int    `json:"maxUses"`
	AssetName string `json:"assetName"`
	Account   string `json:"account"`
}

// nativeLoginSession 令牌绑定的网页登录会话：必须仍在登录令牌缓存中、是交互式登录且属于该用户
func nativeLoginSession(loginToken, userId string) (dto.Authorization, bool) {
	if loginToken == "" {
		return dto.Authorization{}, false
	}
	v, ok := cache.TokenManager.Get(loginToken)
	if !ok {
		return dto.Authorization{}, false
	}
	a, ok := v.(dto.Authorization)
	if !ok || a.Type != nt.LoginToken || a.User == nil || a.User.ID != userId {
		return dto.Authorization{}, false
	}
	return a, true
}

// nativeMfaCheck 多因素认证与登录审批：签发与连接共用。
// 被强制策略覆盖但未登记任何方式的用户不能使用；需要多因素认证而令牌签发时未经二次验证（签发后才开启或被纳入强制策略）的拒绝；
// 登录策略要求审批（按本次客户端 IP）而登录会话不是经审批建立的拒绝
func nativeMfaCheck(user *model.User, mfaMethod string, session dto.Authorization, clientIP string) error {
	if MfaService.NeedsSetup(user) {
		return errors.New("请先在个人中心登记多因素认证方式")
	}
	if MfaService.Required(user) && mfaMethod == "" {
		return errors.New("需要多因素认证：请通过二次验证后重新签发连接令牌")
	}
	if session.ReviewTicketId == "" && LoginReviewRequired(user, clientIP) {
		return errors.New("登录策略要求审批，请经审批登录网页后重新签发连接令牌")
	}
	return nil
}

// Issue 为用户签发令牌
func (s *nativeTokenStore) Issue(ctx context.Context, user *model.User, in NativeIssueInput) (*NativeIssued, error) {
	if !NativeSshdEnabled() {
		return nil, errors.New("内置 SSH 服务未启用，不能使用原生客户端接入")
	}
	session, ok := nativeLoginSession(in.LoginToken, user.ID)
	if !ok {
		return nil, errors.New("原生客户端连接令牌只能在网页登录后签发")
	}
	if in.Protocol != NativeProtocolSSH && in.Protocol != NativeProtocolSFTP {
		return nil, errors.New("不支持的连接方式")
	}
	if user.Status == nt.StatusDisabled {
		return nil, errors.New("该账户已停用")
	}
	asset, err := repository.AssetRepository.FindById(ctx, in.AssetId)
	if err != nil {
		return nil, errors.New("资产不存在")
	}
	if asset.Protocol != nt.SSH {
		return nil, errors.New("原生客户端只支持 SSH 资产")
	}
	// 与接入一致：只能选择授权允许的账号
	options, err := AssetAccountService.Options(ctx, user, &asset)
	if err != nil {
		return nil, err
	}
	account := ""
	allowed := false
	for _, o := range options {
		if o.ID == in.AccountId {
			allowed, account = true, o.Username
			break
		}
	}
	if !allowed {
		return nil, errors.New("您没有权限使用此账号登录该资产")
	}
	if err := nativeMfaCheck(user, in.MfaMethod, session, in.ClientIP); err != nil {
		return nil, err
	}

	t, secret, err := s.mint(user.ID, asset.ID, in.AccountId, in.Protocol, nativeBinding{loginToken: in.LoginToken, mfaMethod: in.MfaMethod, orgId: asset.OrgId})
	if err != nil {
		return nil, err
	}

	host, port := NativeSshdEndpoint()
	return &NativeIssued{
		Username:  t.ID,
		Secret:    secret,
		Protocol:  t.Protocol,
		Host:      host,
		Port:      port,
		ExpiresAt: common.NewJsonTime(t.Expires),
		ExpiresIn: int(NativeTokenTTL.Seconds()),
		MaxUses:   t.MaxUses,
		AssetName: asset.Name,
		Account:   account,
	}, nil
}

// nativeBinding 令牌签发时的登录会话与二次验证
type nativeBinding struct {
	loginToken, mfaMethod string
	orgId                 string // 签发时资产所属组织：在令牌保存之前写入
}

// mint 生成令牌与口令并保存（口令只返回这一次，保存的是 SHA-256）
func (s *nativeTokenStore) mint(userId, assetId, accountId, protocol string, b nativeBinding) (*NativeToken, string, error) {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", err
	}
	secret, err := nativeRandomSecret(24)
	if err != nil {
		return nil, "", err
	}
	now := time.Now()
	t := &NativeToken{
		ID:         NativeTokenPrefix + hex.EncodeToString(raw),
		UserId:     userId,
		AssetId:    assetId,
		AccountId:  accountId,
		Protocol:   protocol,
		Expires:    now.Add(NativeTokenTTL),
		MaxUses:    nativeTokenMaxUses(protocol),
		MfaMethod:  b.mfaMethod,
		OrgId:      b.orgId,
		loginToken: b.loginToken,
		secretHash: sha256.Sum256([]byte(secret)),
		created:    now,
	}
	if b.mfaMethod != "" {
		t.MfaAt = now
	}
	s.put(t)
	return t, secret, nil
}

func (s *nativeTokenStore) put(t *NativeToken) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeLocked()
	// 每个用户最多保留 nativeTokensPerUser 个有效令牌，超出时作废最早签发的
	var oldest *NativeToken
	n := 0
	for _, o := range s.m {
		if o.UserId != t.UserId {
			continue
		}
		n++
		if oldest == nil || o.created.Before(oldest.created) {
			oldest = o
		}
	}
	if n >= nativeTokensPerUser && oldest != nil {
		delete(s.m, oldest.ID)
	}
	s.m[t.ID] = t
}

func (s *nativeTokenStore) purgeLocked() {
	now := time.Now()
	for id, t := range s.m {
		if now.After(t.Expires) {
			delete(s.m, id)
		}
	}
}

// Exists 令牌是否存在且可用（不校验口令、不消耗次数）
func (s *nativeTokenStore) Exists(id string) bool {
	if !IsNativeTokenName(id) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.m[id]
	return ok && time.Now().Before(t.Expires) && t.uses < t.MaxUses
}

// Authenticate 校验口令，通过时返回令牌副本；不计使用次数（打开会话时由 Consume 计）。
// 口令错误计一次失败，达到次数后作废。found 为 false 表示没有这个令牌。
func (s *nativeTokenStore) Authenticate(id, secret string) (tok NativeToken, found bool, ok bool) {
	if !IsNativeTokenName(id) {
		return NativeToken{}, false, false
	}
	sum := sha256.Sum256([]byte(secret))
	s.mu.Lock()
	defer s.mu.Unlock()
	t, exists := s.m[id]
	if !exists {
		return NativeToken{}, false, false
	}
	if time.Now().After(t.Expires) {
		delete(s.m, id)
		return NativeToken{}, true, false
	}
	if t.uses >= t.MaxUses {
		return NativeToken{}, true, false
	}
	if subtle.ConstantTimeCompare(sum[:], t.secretHash[:]) != 1 {
		t.failures++
		if t.failures >= nativeTokenMaxFailures {
			delete(s.m, id)
		}
		return NativeToken{}, true, false
	}
	return *t, true, true
}

// Consume 打开会话时计一次使用：令牌已过期、已作废或次数用完时拒绝。
// 用完的令牌留到过期再清理，作废时仍能找到并关闭用它建立的连接。
func (s *nativeTokenStore) Consume(id string) (NativeToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.m[id]
	if !ok || time.Now().After(t.Expires) {
		return NativeToken{}, errors.New("连接令牌无效或已过期")
	}
	if t.uses >= t.MaxUses {
		return NativeToken{}, errors.New("连接令牌的连接次数已用完，请重新签发")
	}
	t.uses++
	return *t, nil
}

// Track 登记一条经令牌认证的在线连接，作废令牌或用户凭证失效时关闭它；连接结束时调用返回的函数注销
func (s *nativeTokenStore) Track(t *NativeToken, c io.Closer) (untrack func()) {
	l := &nativeLive{tokenId: t.ID, userId: t.UserId, loginToken: t.loginToken, closer: c}
	s.mu.Lock()
	s.live[l] = struct{}{}
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.live, l)
		s.mu.Unlock()
	}
}

// closeLive 关闭符合条件的在线连接（在锁外关闭，避免关闭回调里再取锁时死锁）
func (s *nativeTokenStore) closeLive(match func(*nativeLive) bool) int {
	s.mu.Lock()
	var closers []io.Closer
	for l := range s.live {
		if match(l) {
			closers = append(closers, l.closer)
			delete(s.live, l)
		}
	}
	s.mu.Unlock()
	for _, c := range closers {
		_ = c.Close()
	}
	return len(closers)
}

// Revoke 作废用户自己的令牌，并关闭用它建立的在线连接
func (s *nativeTokenStore) Revoke(userId, id string) bool {
	s.mu.Lock()
	t, ok := s.m[id]
	owned := ok && t.UserId == userId
	if owned {
		delete(s.m, id)
	}
	s.mu.Unlock()
	closed := s.closeLive(func(l *nativeLive) bool { return l.tokenId == id && l.userId == userId })
	return owned || closed > 0
}

// RevokeUser 作废用户的全部令牌并关闭在线连接（改密、重置双因素、全部下线、停用或删除用户时调用）
func (s *nativeTokenStore) RevokeUser(userId string) {
	s.mu.Lock()
	for id, t := range s.m {
		if t.UserId == userId {
			delete(s.m, id)
		}
	}
	s.mu.Unlock()
	s.closeLive(func(l *nativeLive) bool { return l.userId == userId })
	notifyNativeRevoke(userId, "")
}

// RevokeSession 网页登录会话退出（或被管理员踢下线）时作废该会话签发的令牌并断开连接；其他会话签发的不受影响
func (s *nativeTokenStore) RevokeSession(loginToken string) {
	if loginToken == "" {
		return
	}
	s.mu.Lock()
	for id, t := range s.m {
		if t.loginToken == loginToken {
			delete(s.m, id)
		}
	}
	s.mu.Unlock()
	s.closeLive(func(l *nativeLive) bool { return l.loginToken == loginToken })
	notifyNativeRevoke("", loginToken)
}

// CheckConnect 连接时重新检查：用户状态、改密要求、登录策略、签发它的网页登录会话、多因素认证与登录审批。
// 资产授权与账号在创建会话时按网页接入的规则检查（SessionService.Create）。
func (s *nativeTokenStore) CheckConnect(t *NativeToken, clientIP string) (*model.User, error) {
	return s.checkConnect(t, clientIP)
}

func (s *nativeTokenStore) checkConnect(t *NativeToken, clientIP string) (*model.User, error) {
	user, err := repository.UserRepository.FindById(context.TODO(), t.UserId)
	if err != nil {
		return nil, errors.New("您输入的账户或密码不正确.")
	}
	if user.Status == nt.StatusDisabled {
		return nil, errors.New("该账户已停用.")
	}
	if err := LoginPolicyService.Check(user.ID, clientIP); err != nil {
		return &user, err
	}
	if PasswordPolicyService.MustChange(&user) {
		return &user, errors.New("密码已过期或需要修改，请先登录网页修改密码。")
	}
	session, ok := nativeLoginSession(t.loginToken, user.ID)
	if !ok {
		return &user, errors.New("签发该令牌的网页登录已退出或过期，请重新登录后签发")
	}
	if err := nativeMfaCheck(&user, t.MfaMethod, session, clientIP); err != nil {
		return &user, err
	}
	return &user, nil
}

// NativeSshdEndpoint 原生客户端连接内置 SSH 服务用的地址与端口：
// sshd.public-host / sshd.public-port（容器端口映射、NAT 后的对外地址）优先，未配置时端口取监听地址，
// 主机为空表示由浏览器按当前访问的主机名填写。
func NativeSshdEndpoint() (string, int) {
	if config.GlobalCfg == nil || config.GlobalCfg.Sshd == nil {
		return "", 0
	}
	c := config.GlobalCfg.Sshd
	port := c.PublicPort
	if port <= 0 {
		port = listenPort(c.Addr)
	}
	return c.PublicHost, port
}

func listenPort(addr string) int {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return 22
	}
	n := 0
	for _, r := range addr[i+1:] {
		if r < '0' || r > '9' {
			return 22
		}
		n = n*10 + int(r-'0')
	}
	if n <= 0 || n > 65535 {
		return 22
	}
	return n
}

// NativeSshdEnabled 内置 SSH 服务是否启用
func NativeSshdEnabled() bool {
	return config.GlobalCfg != nil && config.GlobalCfg.Sshd != nil && config.GlobalCfg.Sshd.Enable
}

// CheckReservedUsername 平台用户名不能是连接令牌的格式（rst_ + 16 位十六进制，不区分大小写），
// 否则内置 SSH 无法区分令牌与同名用户。新建本地用户、LDAP / OIDC 首次登录建号、导入备份时检查。
func CheckReservedUsername(name string) error {
	if IsNativeTokenName(strings.ToLower(name)) {
		return errors.New("用户名不能是 rst_ 加 16 位十六进制（保留给原生客户端连接令牌）")
	}
	return nil
}

// ---------------------------------------------------------------- 与数据库代理共用

// NativeBindingCheck 原生客户端令牌（内置 SSH 与数据库代理共用）的登录会话、多因素认证与登录审批检查：
// 令牌绑定的网页登录会话必须仍然有效（交互式登录、属于该用户），其余同 nativeMfaCheck。签发与连接时都调用
func NativeBindingCheck(user *model.User, loginToken, mfaMethod, clientIP string) error {
	session, ok := nativeLoginSession(loginToken, user.ID)
	if !ok {
		return errNativeLoginGone
	}
	return nativeMfaCheck(user, mfaMethod, session, clientIP)
}

var errNativeLoginGone = errors.New("签发该令牌的网页登录已退出或过期，请重新登录后签发")

var (
	nativeRevokeMu        sync.Mutex
	nativeRevokeListeners []func(userId, loginToken string)
)

// OnNativeRevoke 登记原生客户端令牌作废时的回调（数据库代理用来作废自己的令牌并断开连接）：
// 用户凭证变化（改密、多因素认证变更、全部下线、停用、工单授权回收等）时 userId 非空，网页登录会话退出时 loginToken 非空
func OnNativeRevoke(f func(userId, loginToken string)) {
	nativeRevokeMu.Lock()
	nativeRevokeListeners = append(nativeRevokeListeners, f)
	nativeRevokeMu.Unlock()
}

func notifyNativeRevoke(userId, loginToken string) {
	nativeRevokeMu.Lock()
	fs := append([]func(string, string){}, nativeRevokeListeners...)
	nativeRevokeMu.Unlock()
	for _, f := range fs {
		f(userId, loginToken)
	}
}
