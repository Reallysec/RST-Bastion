// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"strings"
	"testing"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/dto"
	"next-terminal/server/global/cache"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

func newTokenStore() *nativeTokenStore {
	return newNativeTokenStore()
}

func TestNativeTokenName(t *testing.T) {
	s := newTokenStore()
	tok, secret, err := s.mint("u1", "a1", "", NativeProtocolSSH, nativeBinding{})
	if err != nil {
		t.Fatal(err)
	}
	if !IsNativeTokenName(tok.ID) || !strings.HasPrefix(tok.ID, "rst_") || len(secret) != 24 {
		t.Fatalf("unexpected token %q / secret length %d", tok.ID, len(secret))
	}
	for _, bad := range []string{"rst_", "rst_zzzzzzzzzzzzzzzz", "admin", "rst_0123456789abcdef0", "xst_0123456789abcdef"} {
		if IsNativeTokenName(bad) {
			t.Errorf("%q should not look like a token", bad)
		}
	}
	// 保存的是摘要，不是口令本身
	if strings.Contains(string(s.m[tok.ID].secretHash[:]), secret) {
		t.Fatal("secret stored in clear")
	}
}

func TestNativeTokenAuthenticate(t *testing.T) {
	s := newTokenStore()
	tok, secret, _ := s.mint("u1", "a1", "acc1", NativeProtocolSSH, nativeBinding{})

	if _, found, ok := s.Authenticate("rst_0000000000000000", secret); found || ok {
		t.Fatal("unknown token must not be found")
	}
	if _, found, ok := s.Authenticate(tok.ID, "wrong"); !found || ok {
		t.Fatal("wrong secret must be rejected")
	}
	got, found, ok := s.Authenticate(tok.ID, secret)
	if !found || !ok || got.UserId != "u1" || got.AssetId != "a1" || got.AccountId != "acc1" || got.Protocol != NativeProtocolSSH {
		t.Fatalf("authenticate: %+v %v %v", got, found, ok)
	}
	// 认证不计次数，打开会话（Consume）才计；用完后认证与打开会话都被拒绝
	for i := 0; i < tok.MaxUses+2; i++ {
		if _, _, ok := s.Authenticate(tok.ID, secret); !ok {
			t.Fatal("authentication alone must not use up the token")
		}
	}
	for i := 0; i < tok.MaxUses; i++ {
		if _, err := s.Consume(tok.ID); err != nil {
			t.Fatalf("use %d: %v", i+1, err)
		}
	}
	if _, err := s.Consume(tok.ID); err == nil {
		t.Fatal("exhausted token opened a session")
	}
	if _, found, ok := s.Authenticate(tok.ID, secret); !found || ok {
		t.Fatal("exhausted token must be rejected")
	}
}

func TestNativeTokenFailuresAndExpiry(t *testing.T) {
	s := newTokenStore()
	tok, secret, _ := s.mint("u1", "a1", "", NativeProtocolSFTP, nativeBinding{})
	for i := 0; i < nativeTokenMaxFailures; i++ {
		s.Authenticate(tok.ID, "guess")
	}
	if _, _, ok := s.Authenticate(tok.ID, secret); ok {
		t.Fatal("token must be revoked after repeated failures")
	}

	tok, secret, _ = s.mint("u1", "a1", "", NativeProtocolSFTP, nativeBinding{})
	s.m[tok.ID].Expires = time.Now().Add(-time.Second)
	if s.Exists(tok.ID) {
		t.Fatal("expired token reported as usable")
	}
	if _, found, ok := s.Authenticate(tok.ID, secret); !found || ok {
		t.Fatal("expired token must be rejected")
	}
	if _, ok := s.m[tok.ID]; ok {
		t.Fatal("expired token should be removed")
	}
}

func TestNativeTokenPerUserCapAndRevoke(t *testing.T) {
	s := newTokenStore()
	first, _, _ := s.mint("u1", "a1", "", NativeProtocolSSH, nativeBinding{})
	for i := 0; i < nativeTokensPerUser; i++ {
		time.Sleep(time.Millisecond)
		s.mint("u1", "a1", "", NativeProtocolSSH, nativeBinding{})
	}
	if s.Exists(first.ID) {
		t.Fatal("oldest token should be dropped when the per-user cap is reached")
	}
	other, _, _ := s.mint("u2", "a1", "", NativeProtocolSSH, nativeBinding{})
	if s.Revoke("u1", other.ID) || !s.Exists(other.ID) {
		t.Fatal("a user must not revoke another user's token")
	}
	if !s.Revoke("u2", other.ID) || s.Exists(other.ID) {
		t.Fatal("owner revoke failed")
	}
	s.RevokeUser("u1")
	for _, tk := range s.m {
		if tk.UserId == "u1" {
			t.Fatal("RevokeUser left tokens behind")
		}
	}
}

func TestListenPort(t *testing.T) {
	for addr, want := range map[string]int{"0.0.0.0:2022": 2022, ":8089": 8089, "[::]:22": 22, "": 22, "host:x": 22} {
		if got := listenPort(addr); got != want {
			t.Errorf("listenPort(%q) = %d, want %d", addr, got, want)
		}
	}
}

type countCloser struct{ n int }

func (c *countCloser) Close() error { c.n++; return nil }

// 打开会话时计次数：过期、作废的令牌拒绝；作废令牌、用户凭证失效时关闭用它建立的在线连接
func TestNativeTokenConsumeAndLiveConnections(t *testing.T) {
	s := newTokenStore()
	tok, _, _ := s.mint("u1", "a1", "", NativeProtocolSSH, nativeBinding{})
	got, err := s.Consume(tok.ID)
	if err != nil || got.ID != tok.ID {
		t.Fatalf("consume: %v", err)
	}
	c1, c2, other := &countCloser{}, &countCloser{}, &countCloser{}
	untrack1 := s.Track(&got, c1)
	s.Track(&got, c2)
	otherTok, _, _ := s.mint("u2", "a1", "", NativeProtocolSSH, nativeBinding{})
	s.Track(otherTok, other)

	untrack1() // 正常结束的连接不再被关闭
	if !s.Revoke("u1", tok.ID) {
		t.Fatal("revoke failed")
	}
	if c1.n != 0 || c2.n != 1 || other.n != 0 {
		t.Fatalf("closed: c1=%d c2=%d other=%d", c1.n, c2.n, other.n)
	}
	if _, err := s.Consume(tok.ID); err == nil {
		t.Fatal("revoked token opened a session")
	}
	// 作废他人的令牌：不关闭连接
	if s.Revoke("u1", otherTok.ID) || other.n != 0 {
		t.Fatal("revoked another user's token")
	}

	expired, _, _ := s.mint("u1", "a1", "", NativeProtocolSSH, nativeBinding{})
	s.m[expired.ID].Expires = time.Now().Add(-time.Second)
	if _, err := s.Consume(expired.ID); err == nil {
		t.Fatal("expired token opened a session")
	}
}

// 用户凭证失效（改密、全部下线、停用、删除都走 RevokeUserTokens）时作废令牌并断开连接
func TestRevokeUserTokensRevokesNativeTokens(t *testing.T) {
	old := NativeTokenService
	t.Cleanup(func() { NativeTokenService = old })
	NativeTokenService = newTokenStore()
	tok, _, _ := NativeTokenService.mint("u-revoke", "a1", "", NativeProtocolSFTP, nativeBinding{})
	c := &countCloser{}
	NativeTokenService.Track(tok, c)
	UserService.RevokeUserTokens("u-revoke", true)
	if NativeTokenService.Exists(tok.ID) || c.n != 1 {
		t.Fatalf("token left usable or connection open: exists=%v closed=%d", NativeTokenService.Exists(tok.ID), c.n)
	}
}

func TestReservedUsername(t *testing.T) {
	for _, name := range []string{"rst_0123456789abcdef", "RST_0123456789ABCDEF"} {
		if CheckReservedUsername(name) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for _, name := range []string{"rst_admin", "alice", "rst_0123456789abcde"} {
		if err := CheckReservedUsername(name); err != nil {
			t.Errorf("%s rejected: %v", name, err)
		}
	}
	if _, err := UserService.CreateUser(tctx, model.User{Username: "rst_00000000deadbeef", Password: "x"}); err == nil {
		t.Fatal("created a user with a reserved name")
	}
}

// nativeTestSession 在登录令牌缓存里放一个网页登录会话，返回登录令牌
func nativeTestSession(t *testing.T, user *model.User, reviewTicketId string) string {
	t.Helper()
	token := NewToken()
	cache.TokenManager.Set(token, dto.Authorization{Token: token, Type: nt.LoginToken, User: user, ReviewTicketId: reviewTicketId}, cache.NotRememberExpiration)
	t.Cleanup(func() { cache.TokenManager.Delete(token) })
	return token
}

// 连接时重新检查：用户状态、签发它的网页登录会话仍然有效且属于该用户、签发后才开启的多因素认证
func TestNativeTokenCheckConnect(t *testing.T) {
	ctx := tctx
	user := testUser(t, "native")
	s := newTokenStore()
	login := nativeTestSession(t, user, "")
	tok, _, _ := s.mint(user.ID, "a1", "", NativeProtocolSSH, nativeBinding{loginToken: login})
	if _, err := s.checkConnect(tok, "127.0.0.1"); err != nil {
		t.Fatalf("enabled user: %v", err)
	}
	// 没有绑定登录会话、绑定的是别人的会话：拒绝
	orphan, _, _ := s.mint(user.ID, "a1", "", NativeProtocolSSH, nativeBinding{})
	if _, err := s.checkConnect(orphan, "127.0.0.1"); err == nil {
		t.Fatal("token without a login session accepted")
	}
	other := testUser(t, "native-other")
	stolen, _, _ := s.mint(user.ID, "a1", "", NativeProtocolSSH, nativeBinding{loginToken: nativeTestSession(t, other, "")})
	if _, err := s.checkConnect(stolen, "127.0.0.1"); err == nil {
		t.Fatal("token bound to another user's session accepted")
	}

	// 签发后才开启身份验证器：签发时没有经过二次验证的令牌不能再用；签发时通过了的可以
	if err := repository.UserRepository.Update(ctx, &model.User{ID: user.ID, TOTPSecret: "JBSWY3DPEHPK3PXP"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.checkConnect(tok, "127.0.0.1"); err == nil || !strings.Contains(err.Error(), "多因素认证") {
		t.Fatalf("expected MFA error, got %v", err)
	}
	withMfa, _, _ := s.mint(user.ID, "a1", "", NativeProtocolSSH, nativeBinding{loginToken: login, mfaMethod: MfaTOTP})
	if withMfa.MfaAt.IsZero() {
		t.Fatal("step-up time not recorded")
	}
	if _, err := s.checkConnect(withMfa, "127.0.0.1"); err != nil {
		t.Fatalf("token issued with step-up: %v", err)
	}
	if err := repository.UserRepository.Update(ctx, &model.User{ID: user.ID, Status: nt.StatusDisabled}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.checkConnect(withMfa, "127.0.0.1"); err == nil {
		t.Fatal("disabled user must be rejected")
	}
}

// 被强制多因素认证但还没有登记任何方式：签发与连接都拒绝
func TestNativeTokenMfaNeedsSetup(t *testing.T) {
	useMfa(t, newFakeSms(t), map[string]interface{}{PropMfaEnforce: "all"})
	user := testUser(t, "native-setup")
	if !MfaService.NeedsSetup(user) {
		t.Fatal("MFA enforcement not effective")
	}
	s := newTokenStore()
	login := nativeTestSession(t, user, "")
	if err := nativeMfaCheck(user, "", dto.Authorization{}, "127.0.0.1"); err == nil || !strings.Contains(err.Error(), "登记") {
		t.Fatalf("issue for user without enrolled MFA: %v", err)
	}
	tok, _, _ := s.mint(user.ID, "a1", "", NativeProtocolSSH, nativeBinding{loginToken: login, mfaMethod: MfaSMS})
	if _, err := s.checkConnect(tok, "127.0.0.1"); err == nil || !strings.Contains(err.Error(), "登记") {
		t.Fatalf("connect for user without enrolled MFA: %v", err)
	}
	// 需要多因素认证而签发时没有二次验证：拒绝签发
	if err := SetUserPhone(user.ID, digitsPhone()); err != nil {
		t.Fatal(err)
	}
	u, _ := repository.UserRepository.FindById(tctx, user.ID)
	if err := nativeMfaCheck(&u, "", dto.Authorization{}, "127.0.0.1"); err == nil {
		t.Fatal("issued without step-up while MFA is required")
	}
	if err := nativeMfaCheck(&u, MfaSMS, dto.Authorization{}, "127.0.0.1"); err != nil {
		t.Fatalf("issue after step-up: %v", err)
	}
}

// 退出单个登录会话只作废该会话签发的令牌并断开其连接；登录会话过期（不在缓存中）后令牌不能再连接
func TestNativeTokenLogoutScope(t *testing.T) {
	old := NativeTokenService
	t.Cleanup(func() { NativeTokenService = old })
	NativeTokenService = newTokenStore()
	// 与 app/cache.go 相同：登录令牌移除（退出、踢下线、过期）时由 OnEvicted 作废该登录签发的令牌
	cache.TokenManager.OnEvicted(UserService.OnEvicted)
	t.Cleanup(func() { cache.TokenManager.OnEvicted(nil) })
	user := testUser(t, "native-logout")
	a, b := nativeTestSession(t, user, ""), nativeTestSession(t, user, "")
	ta, _, _ := NativeTokenService.mint(user.ID, "a1", "", NativeProtocolSSH, nativeBinding{loginToken: a})
	tb, _, _ := NativeTokenService.mint(user.ID, "a1", "", NativeProtocolSFTP, nativeBinding{loginToken: b})
	ca, cb := &countCloser{}, &countCloser{}
	NativeTokenService.Track(ta, ca)
	NativeTokenService.Track(tb, cb)

	UserService.Logout(a)
	if NativeTokenService.Exists(ta.ID) || ca.n != 1 {
		t.Fatalf("logged-out session's token left usable: exists=%v closed=%d", NativeTokenService.Exists(ta.ID), ca.n)
	}
	if !NativeTokenService.Exists(tb.ID) || cb.n != 0 {
		t.Fatal("logout revoked another session's token")
	}
	// 登录会话过期（缓存清理过期项时同样触发 OnEvicted）：令牌作废、连接断开，即使还没被清理，连接时也拒绝
	expiring := NewToken()
	cache.TokenManager.Set(expiring, dto.Authorization{Token: expiring, Type: nt.LoginToken, User: user}, 20*time.Millisecond)
	te, _, _ := NativeTokenService.mint(user.ID, "a1", "", NativeProtocolSSH, nativeBinding{loginToken: expiring})
	ce := &countCloser{}
	NativeTokenService.Track(te, ce)
	time.Sleep(40 * time.Millisecond)
	if _, err := NativeTokenService.checkConnect(te, "127.0.0.1"); err == nil {
		t.Fatal("token of an expired login session accepted")
	}
	cache.TokenManager.DeleteExpired()
	if NativeTokenService.Exists(te.ID) || ce.n != 1 {
		t.Fatalf("expired login left token usable: exists=%v closed=%d", NativeTokenService.Exists(te.ID), ce.n)
	}
	if !NativeTokenService.Exists(tb.ID) || cb.n != 0 {
		t.Fatal("expiry of another login revoked this token")
	}
	// 全部下线：作废全部
	tc, _, _ := NativeTokenService.mint(user.ID, "a1", "", NativeProtocolSSH, nativeBinding{loginToken: nativeTestSession(t, user, "")})
	UserService.RevokeUserTokens(user.ID, true)
	if NativeTokenService.Exists(tb.ID) || NativeTokenService.Exists(tc.ID) || cb.n != 1 {
		t.Fatal("revoke-all left tokens usable")
	}
}

// 签发（可选账号）与连接（创建会话）按同一规则选出授权：工单授权限定的账号两边都允许，授权回收后两边都拒绝
func TestNativeIssueAndConnectPickSameGrant(t *testing.T) {
	ctx := tctx
	user := testUser(t, "native-grant")
	asset := model.Asset{ID: utils.UUID(), Name: "native-grant-" + utils.UUID()[:8], Protocol: nt.SSH, IP: "127.0.0.1", Port: 1,
		AccountType: nt.Custom, Username: "root", Password: "-", Active: true}
	if err := repository.AssetRepository.Create(ctx, &asset); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.AssetRepository.DeleteById(ctx, asset.ID) })
	deploy := model.AssetAccount{ID: utils.UUID(), AssetId: asset.ID, Name: "deploy", AccountType: nt.Custom, Username: "deploy", Password: "-"}
	if err := tdb().Create(&deploy).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tdb().Where("asset_id = ?", asset.ID).Delete(&model.AssetAccount{}) })
	grant := &model.Authorised{ID: utils.UUID(), AssetId: asset.ID, UserId: user.ID, Accounts: "deploy", TicketId: "tk-native",
		ValidTo: time.Now().Add(time.Hour).UnixMilli(), Created: common.NowJsonTime()}
	if err := tdb().Create(grant).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tdb().Where("user_id = ?", user.ID).Delete(&model.Authorised{}) })

	offered := func() []string {
		opts, err := AssetAccountService.Options(ctx, user, &asset)
		if err != nil {
			return nil
		}
		var ids []string
		for _, o := range opts {
			ids = append(ids, o.ID)
		}
		return ids
	}
	if got := offered(); len(got) != 1 || got[0] != deploy.ID {
		t.Fatalf("issue offers %v, want only the deploy account", got)
	}
	sess, err := SessionService.Create(tctx, "127.0.0.1", asset.ID, deploy.ID, nt.Terminal, user)
	if err != nil {
		t.Fatalf("connect with granted account: %v", err)
	}
	t.Cleanup(func() { _ = repository.SessionRepository.DeleteById(ctx, sess.ID) })
	if _, err := SessionService.Create(tctx, "127.0.0.1", asset.ID, "", nt.Terminal, user); err == nil {
		t.Fatal("connect with an account the grant does not allow")
	}
	tdb().Where("id = ?", grant.ID).Delete(&model.Authorised{})
	if got := offered(); len(got) != 0 {
		t.Fatalf("issue still offers %v after the grant is gone", got)
	}
	if _, err := SessionService.Create(tctx, "127.0.0.1", asset.ID, deploy.ID, nt.Terminal, user); err == nil {
		t.Fatal("connect after the grant is gone")
	}
}
