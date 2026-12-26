// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"testing"

	"next-terminal/server/service"
)

func bound(t *testing.T, s *tokenStore, userId, loginToken string) *Token {
	t.Helper()
	tok, err := s.IssueBound(tokenBinding{userId: userId, loginToken: loginToken, mfaMethod: "totp"}, "a1", "", "mysql")
	if err != nil {
		t.Fatal(err)
	}
	if tok.LoginToken != loginToken || tok.MfaMethod != "totp" {
		t.Fatalf("binding not kept: %+v", tok)
	}
	return tok
}

// 网页登录退出只作废该会话签发的令牌与会话；用户凭证变化作废该用户的全部
func TestTokenRevokeBinding(t *testing.T) {
	s := newTokenStore()
	a := bound(t, s, "u1", "lt1")
	b := bound(t, s, "u1", "lt2")
	c := bound(t, s, "u2", "lt3")
	s.track("s-a", tokenBinding{userId: "u1", loginToken: "lt1"})
	s.track("s-b", tokenBinding{userId: "u1", loginToken: "lt2"})
	s.track("s-c", tokenBinding{userId: "u2", loginToken: "lt3"})

	if got := s.revokeBinding("", "lt1"); len(got) != 1 || got[0] != "s-a" {
		t.Fatalf("logout closes %v", got)
	}
	if _, ok := s.Begin(a.ID, "mysql"); ok {
		t.Fatal("token of the logged-out session still usable")
	}
	if _, ok := s.Begin(b.ID, "mysql"); !ok {
		t.Fatal("token of another session revoked")
	}
	s.Finish(b.ID, true)
	if got := s.revokeBinding("u1", ""); len(got) != 1 || got[0] != "s-b" {
		t.Fatalf("credential change closes %v", got)
	}
	if _, ok := s.Begin(b.ID, "mysql"); ok {
		t.Fatal("user's token still usable")
	}
	if _, ok := s.Begin(c.ID, "mysql"); !ok {
		t.Fatal("other user's token revoked")
	}
	// 会话结束后注销，不再断开
	s.untrack("s-c")
	if got := s.revokeBinding("u2", ""); len(got) != 0 {
		t.Fatalf("ended session closed again: %v", got)
	}
}

// 与内置 SSH 的原生客户端令牌同一批事件：改密、多因素认证变更等调用 RevokeUser，退出登录调用 RevokeSession
func TestNativeRevokeEventsRevokeDbTokens(t *testing.T) {
	old := tokens
	tokens = newTokenStore()
	t.Cleanup(func() { tokens = old })
	byUser := bound(t, tokens, "u-native", "lt-a")
	bySession := bound(t, tokens, "u-other", "lt-b")

	service.NativeTokenService.RevokeUser("u-native")
	if _, ok := tokens.Begin(byUser.ID, "mysql"); ok {
		t.Fatal("RevokeUser did not revoke the db token")
	}
	service.NativeTokenService.RevokeSession("lt-b")
	if _, ok := tokens.Begin(bySession.ID, "mysql"); ok {
		t.Fatal("RevokeSession did not revoke the db token")
	}
}

// 令牌在登记到令牌表之前就带上组织：连接方不会读到空组织
func TestIssueBoundSetsOrgBeforeStore(t *testing.T) {
	tok, err := tokens.IssueBound(tokenBinding{userId: "u-org-" + t.Name(), orgId: "org-x"}, "asset-x", "acc", "mysql")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tokens.Consume(tok.ID) })
	if tok.OrgId != "org-x" {
		t.Fatalf("token org = %q", tok.OrgId)
	}
}
