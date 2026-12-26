// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"

	"next-terminal/server/common/nt"
	"next-terminal/server/dto"
	"next-terminal/server/global/cache"
)

// 数据库代理复用的登录会话检查：会话必须仍在缓存中、是交互式登录且属于该用户
func TestNativeBindingCheck(t *testing.T) {
	user := testUser(t, "binding")
	login := nativeTestSession(t, user, "")
	if err := NativeBindingCheck(user, login, "", "127.0.0.1"); err != nil {
		t.Fatalf("valid session: %v", err)
	}
	if err := NativeBindingCheck(user, "", "", "127.0.0.1"); err == nil {
		t.Fatal("no session accepted")
	}
	other := testUser(t, "binding-other")
	if err := NativeBindingCheck(other, login, "", "127.0.0.1"); err == nil {
		t.Fatal("someone else's session accepted")
	}
	apiToken := NewToken()
	cache.TokenManager.Set(apiToken, dto.Authorization{Token: apiToken, Type: nt.AccessToken, User: user}, cache.NotRememberExpiration)
	t.Cleanup(func() { cache.TokenManager.Delete(apiToken) })
	if err := NativeBindingCheck(user, apiToken, "", "127.0.0.1"); err == nil {
		t.Fatal("API access token accepted")
	}
	cache.TokenManager.Delete(login)
	if err := NativeBindingCheck(user, login, "", "127.0.0.1"); err == nil {
		t.Fatal("logged-out session accepted")
	}
}

// 作废原生客户端令牌的事件通知登记的回调
func TestOnNativeRevoke(t *testing.T) {
	var got []string
	OnNativeRevoke(func(userId, loginToken string) { got = append(got, userId+"|"+loginToken) })
	NativeTokenService.RevokeUser("u-revoke")
	NativeTokenService.RevokeSession("lt-revoke")
	NativeTokenService.RevokeSession("") // 空会话不通知
	if len(got) != 2 || got[0] != "u-revoke|" || got[1] != "|lt-revoke" {
		t.Fatalf("notified %v", got)
	}
}
