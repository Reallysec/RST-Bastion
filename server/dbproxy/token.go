// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math/big"
	"sync"
	"time"

	"next-terminal/server/api"
	"next-terminal/server/service"
)

const (
	// TokenTTL 连接令牌的有效期：过期后不能再建立新连接（已建立的连接不受影响）
	TokenTTL = 10 * time.Minute
	// TokenMaxUses 一个令牌最多建立的连接数（DBeaver 等客户端会同时开元数据连接与查询连接）
	TokenMaxUses = 10
	// tokenMaxFailures 密码错误达到次数后令牌作废（进行中的认证也计入，并发尝试不能超过）
	tokenMaxFailures = 5
	// tokenMaxPerUser 一个用户同时有效的令牌数，超出时作废最早签发的
	tokenMaxPerUser = 50
	// tokenIssueBurst、tokenIssueWindow 一个用户在时间窗口内最多签发的令牌数
	tokenIssueBurst  = 30
	tokenIssueWindow = time.Minute
	// tokenMaxTotal 内存中最多保存的令牌数
	tokenMaxTotal = 20000
	// tokenPurgeInterval 清理过期令牌的最短间隔（清理要遍历全部令牌，不在每次签发时进行）
	tokenPurgeInterval = 10 * time.Second
)

// Token 原生客户端的短期连接令牌：用户名为令牌 ID，密码为随机口令。
// 只保存在内存中（重启或过期即失效），限定签发给的用户、资产与账号。
type Token struct {
	ID        string
	OrgId     string // 签发时资产所属组织：连接时在该组织内建会话
	Secret    string
	UserId    string
	AssetId   string
	AccountId string
	Protocol  string
	Issued    time.Time
	Expires   time.Time
	// LoginToken 签发令牌的网页登录会话（该会话退出或过期后不能再连接）；MfaMethod 签发时通过的二次验证方式
	LoginToken string
	MfaMethod  string

	uses     int
	failures int
	inflight int // 已取出、尚未得出结果的认证
}

type tokenStore struct {
	mu        sync.Mutex
	m         map[string]*Token
	issued    map[string][]time.Time // 用户最近的签发时间（限流）
	lastPurge time.Time
	// live 经令牌建立、仍在进行的会话（会话 ID → 绑定），凭证变化或网页登录退出时断开
	live map[string]tokenBinding
}

var tokens = newTokenStore()

func newTokenStore() *tokenStore {
	return &tokenStore{m: map[string]*Token{}, issued: map[string][]time.Time{}, live: map[string]tokenBinding{}}
}

var (
	errTokenRate = errors.New("令牌签发过于频繁，请稍后再试")
	errTokenFull = errors.New("当前有效的连接令牌过多，请稍后再试")
)

const secretAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

func randomString(n int) string {
	b := make([]byte, n)
	max := big.NewInt(int64(len(secretAlphabet)))
	for i := range b {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			panic(err)
		}
		b[i] = secretAlphabet[v.Int64()]
	}
	return string(b)
}

// tokenBinding 令牌所属的用户、签发它的网页登录会话与二次验证方式
type tokenBinding struct {
	userId, loginToken, mfaMethod string
	orgId                         string // 签发时资产所属组织：在令牌登记之前写入，避免连接看到空组织
}

// Issue 签发不绑定登录会话的令牌（测试用）
func (s *tokenStore) Issue(userId, assetId, accountId, protocol string) (*Token, error) {
	return s.IssueBound(tokenBinding{userId: userId}, assetId, accountId, protocol)
}

// IssueBound 签发令牌：每个用户限流，并只保留最近的若干个
func (s *tokenStore) IssueBound(b tokenBinding, assetId, accountId, protocol string) (*Token, error) {
	userId := b.userId
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	now := time.Now()
	t := &Token{
		ID:         "rst_" + hex.EncodeToString(raw),
		Secret:     randomString(24),
		UserId:     userId,
		AssetId:    assetId,
		AccountId:  accountId,
		Protocol:   protocol,
		Issued:     now,
		Expires:    now.Add(TokenTTL),
		LoginToken: b.loginToken,
		MfaMethod:  b.mfaMethod,
		OrgId:      b.orgId,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Sub(s.lastPurge) >= tokenPurgeInterval || len(s.m) >= tokenMaxTotal {
		s.purge(now)
	}
	recent := s.issued[userId][:0]
	for _, at := range s.issued[userId] {
		if now.Sub(at) < tokenIssueWindow {
			recent = append(recent, at)
		}
	}
	if len(recent) >= tokenIssueBurst {
		s.issued[userId] = recent
		return nil, errTokenRate
	}
	if len(s.m) >= tokenMaxTotal {
		return nil, errTokenFull
	}
	s.issued[userId] = append(recent, now)
	var mine []*Token
	for _, o := range s.m {
		if o.UserId == userId {
			mine = append(mine, o)
		}
	}
	for len(mine) >= tokenMaxPerUser {
		oldest := 0
		for i, o := range mine {
			if o.Issued.Before(mine[oldest].Issued) {
				oldest = i
			}
		}
		delete(s.m, mine[oldest].ID)
		mine = append(mine[:oldest], mine[oldest+1:]...)
	}
	s.m[t.ID] = t
	return t, nil
}

func (s *tokenStore) purge(now time.Time) {
	s.lastPurge = now
	for id, t := range s.m {
		if now.After(t.Expires) {
			delete(s.m, id)
		}
	}
	for user, list := range s.issued {
		if len(list) == 0 || now.Sub(list[len(list)-1]) >= tokenIssueWindow {
			delete(s.issued, user)
		}
	}
}

// Begin 开始一次认证：取出可用于该协议的令牌副本（调用方用它的 Secret 校验客户端），并占用一次尝试机会。
// 已失败次数加进行中的认证达到上限时不再给出，同一令牌的并发猜测不会超过上限。
// 返回 true 时调用方必须以认证结果调用 Finish。
func (s *tokenStore) Begin(id, protocol string) (Token, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.m[id]
	if !ok || t.Protocol != protocol || time.Now().After(t.Expires) || t.uses >= TokenMaxUses ||
		t.failures+t.inflight >= tokenMaxFailures {
		return Token{}, false
	}
	t.inflight++
	return *t, true
}

// Finish 结束 Begin 开始的认证；失败达到次数后令牌作废
func (s *tokenStore) Finish(id string, success bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.m[id]
	if !ok {
		return
	}
	t.inflight = max(t.inflight-1, 0)
	if !success {
		t.failures++
		if t.failures >= tokenMaxFailures {
			delete(s.m, id)
		}
	}
}

// Consume 认证成功后计一次使用；用完即作废。返回 false 表示令牌已失效（并发用尽或已作废）
func (s *tokenStore) Consume(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.m[id]
	if !ok || time.Now().After(t.Expires) || t.uses >= TokenMaxUses {
		return false
	}
	t.uses++
	if t.uses >= TokenMaxUses {
		delete(s.m, id)
	}
	return true
}

// Revoke 作废用户的令牌：assetId 为空时作废该用户的全部令牌。返回作废的个数
func (s *tokenStore) Revoke(userId, assetId string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, t := range s.m {
		if t.UserId == userId && (assetId == "" || t.AssetId == assetId) {
			delete(s.m, id)
			n++
		}
	}
	return n
}

// track 登记一个经令牌建立的会话；untrack 在会话结束时注销
func (s *tokenStore) track(sessionId string, b tokenBinding) {
	s.mu.Lock()
	s.live[sessionId] = b
	s.mu.Unlock()
}

func (s *tokenStore) untrack(sessionId string) {
	s.mu.Lock()
	delete(s.live, sessionId)
	s.mu.Unlock()
}

// revokeBinding 用户凭证变化（userId 非空）或网页登录会话退出（loginToken 非空）：作废对应的令牌，
// 返回需要断开的会话 ID（从登记中移除）
func (s *tokenStore) revokeBinding(userId, loginToken string) []string {
	match := func(uid, lt string) bool {
		return userId != "" && uid == userId || loginToken != "" && lt == loginToken
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, t := range s.m {
		if match(t.UserId, t.LoginToken) {
			delete(s.m, id)
		}
	}
	var sessions []string
	for id, b := range s.live {
		if match(b.userId, b.loginToken) {
			sessions = append(sessions, id)
			delete(s.live, id)
		}
	}
	return sessions
}

// 用户凭证变化或网页登录退出时（与内置 SSH 的原生客户端令牌同一批事件）：作废数据库令牌并断开经令牌建立的会话
func init() { service.OnNativeRevoke(revokeNative) }

func revokeNative(userId, loginToken string) {
	for _, id := range tokens.revokeBinding(userId, loginToken) {
		service.SessionService.CloseSessionById(id, api.ForcedDisconnect, "登录凭证已变更或网页登录已退出，连接已断开")
	}
}
