// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"next-terminal/server/common/nt"
	"next-terminal/server/config"

	"github.com/labstack/echo/v4"
)

func TestGetTokenTransport(t *testing.T) {
	e := echo.New()
	newCtx := func(method, target, route string, setup func(r *http.Request)) echo.Context {
		req := httptest.NewRequest(method, target, nil)
		req.Host = "bastion.example"
		setup(req)
		c := e.NewContext(req, httptest.NewRecorder())
		c.SetPath(route)
		return c
	}
	cookie := func(r *http.Request) { r.AddCookie(&http.Cookie{Name: TokenCookieName, Value: "ck"}) }
	ws := func(origin string) func(r *http.Request) {
		return func(r *http.Request) {
			cookie(r)
			r.Header.Set("Upgrade", "websocket")
			r.Header.Set("Origin", origin)
		}
	}
	cases := []struct {
		name string
		c    echo.Context
		want string
	}{
		{"请求头", newCtx("GET", "/assets", "/assets", func(r *http.Request) { r.Header.Set(nt.Token, "hdr"); cookie(r) }), "hdr"},
		{"查询参数不再接受", newCtx("GET", "/sessions/1/download?X-Auth-Token=q", "/sessions/:id/download", func(r *http.Request) {}), ""},
		{"下载用 Cookie", newCtx("GET", "/sessions/1/download?file=a", "/sessions/:id/download", cookie), "ck"},
		{"普通接口不接受 Cookie", newCtx("GET", "/assets", "/assets", cookie), ""},
		{"POST 不接受 Cookie", newCtx("POST", "/sessions/1/download", "/sessions/:id/download", cookie), ""},
		{"同源 WebSocket", newCtx("GET", "/sessions/1/ssh", "/sessions/:id/ssh", ws("http://bastion.example")), "ck"},
		{"跨站 WebSocket", newCtx("GET", "/sessions/1/ssh", "/sessions/:id/ssh", ws("https://evil.example")), ""},
		{"图形隧道 WebSocket", newCtx("GET", "/sessions/1/tunnel", "/sessions/:id/tunnel", ws("http://bastion.example")), "ck"},
		{"数据库网页客户端 WebSocket", newCtx("GET", "/worker/db/sessions/1/ws", "/worker/db/sessions/:id/ws", ws("http://bastion.example")), "ck"},
		{"其他路由的 WebSocket 不接受 Cookie", newCtx("GET", "/assets", "/assets", ws("http://bastion.example")), ""},
	}
	for _, tc := range cases {
		if got := GetToken(tc.c); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestSyncTokenCookie(t *testing.T) {
	e := echo.New()
	req := httptest.NewRequest("GET", "/account/info", nil)
	req.Header.Set(nt.Token, "tok")
	rec := httptest.NewRecorder()
	SyncTokenCookie(e.NewContext(req, rec), "tok", false)
	res := rec.Result()
	cks := res.Cookies()
	if len(cks) != 1 || cks[0].Value != "tok" || !cks[0].HttpOnly || cks[0].SameSite != http.SameSiteStrictMode || cks[0].Secure {
		t.Fatalf("cookie = %+v", cks)
	}
	// 已一致时不重复下发
	req2 := httptest.NewRequest("GET", "/account/info", nil)
	req2.Header.Set(nt.Token, "tok")
	req2.AddCookie(&http.Cookie{Name: TokenCookieName, Value: "tok"})
	rec2 := httptest.NewRecorder()
	SyncTokenCookie(e.NewContext(req2, rec2), "tok", false)
	if len(rec2.Result().Cookies()) != 0 {
		t.Fatal("cookie re-sent")
	}
	// TLS 反向代理后面、没有配置可信代理：页面来源为 https 时仍设置 Secure
	req3 := httptest.NewRequest("GET", "/account/info", nil)
	req3.Header.Set(nt.Token, "tok")
	req3.Header.Set(echo.HeaderXForwardedProto, "https")
	req3.Header.Set("Referer", "https://bastion.example/assets")
	rec3 := httptest.NewRecorder()
	SyncTokenCookie(e.NewContext(req3, rec3), "tok", false)
	if cks := rec3.Result().Cookies(); len(cks) != 1 || !cks[0].Secure {
		t.Fatalf("cookie behind TLS proxy = %+v", cks)
	}
}

// cors-origins 中的 "*" 不放开 WebSocket；逐个列出的来源可以
func TestWebSocketOriginIgnoresWildcard(t *testing.T) {
	old := config.GlobalCfg.Server.CorsOrigins
	defer func() { config.GlobalCfg.Server.CorsOrigins = old }()
	config.GlobalCfg.Server.CorsOrigins = []string{"*", "https://console.example/"}
	req := func(origin string) *http.Request {
		r := httptest.NewRequest("GET", "/sessions/1/ssh", nil)
		r.Host = "bastion.example"
		r.Header.Set("Origin", origin)
		return r
	}
	if checkWebSocketOrigin(req("https://evil.example")) {
		t.Fatal("wildcard allowed a cross-site WebSocket")
	}
	if !checkWebSocketOrigin(req("https://console.example")) {
		t.Fatal("listed origin refused")
	}
}

// HTTPS 下令牌 Cookie 用 __Host- 前缀（Secure、Path=/、无 Domain）；带着旧名称 Cookie 的浏览器迁移到新名称并清除旧的
func TestHostPrefixedTokenCookie(t *testing.T) {
	e := echo.New()
	var getVia func(https bool, route, target string, cookies ...*http.Cookie) string
	httpsReq := func(cookies ...*http.Cookie) *http.Request {
		r := httptest.NewRequest("GET", "/account/info", nil)
		r.TLS = &tls.ConnectionState{}
		r.Header.Set(nt.Token, "tok")
		for _, ck := range cookies {
			r.AddCookie(ck)
		}
		return r
	}
	byName := func(rec *httptest.ResponseRecorder) map[string]*http.Cookie {
		m := map[string]*http.Cookie{}
		for _, ck := range rec.Result().Cookies() {
			m[ck.Name] = ck
		}
		return m
	}

	rec := httptest.NewRecorder()
	SyncTokenCookie(e.NewContext(httpsReq(), rec), "tok", false)
	cks := byName(rec)
	ck := cks[SecureTokenCookieName]
	if len(cks) != 1 || ck == nil || ck.Value != "tok" || !ck.Secure || ck.Path != "/" || ck.Domain != "" || !ck.HttpOnly {
		t.Fatalf("https cookie = %+v", rec.Result().Cookies())
	}
	// 已是新名称：不重复下发
	rec = httptest.NewRecorder()
	SyncTokenCookie(e.NewContext(httpsReq(&http.Cookie{Name: SecureTokenCookieName, Value: "tok"}), rec), "tok", false)
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("cookie re-sent")
	}
	// 升级前登录的浏览器只有旧名称：下一次接口响应补发新 Cookie 并清除旧的
	rec = httptest.NewRecorder()
	SyncTokenCookie(e.NewContext(httpsReq(&http.Cookie{Name: TokenCookieName, Value: "tok"}), rec), "tok", false)
	cks = byName(rec)
	if cks[SecureTokenCookieName] == nil || cks[SecureTokenCookieName].Value != "tok" || cks[TokenCookieName] == nil || cks[TokenCookieName].MaxAge >= 0 {
		t.Fatalf("migration cookies = %+v", rec.Result().Cookies())
	}
	// 新 Cookie 已就绪、旧的没清掉（如浏览器拒绝）：不再每个请求都重复下发
	rec = httptest.NewRecorder()
	SyncTokenCookie(e.NewContext(httpsReq(&http.Cookie{Name: SecureTokenCookieName, Value: "tok"}, &http.Cookie{Name: TokenCookieName, Value: "tok"}), rec), "tok", false)
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("cookies re-sent every request: %+v", rec.Result().Cookies())
	}

	// WebSocket 握手和下载：HTTPS 下只接受 __Host- 名称；明文 HTTP 下接受旧名称
	get := func(route, target string, cookies ...*http.Cookie) string {
		return getVia(true, route, target, cookies...)
	}
	getVia = func(https bool, route, target string, cookies ...*http.Cookie) string {
		r := httptest.NewRequest("GET", target, nil)
		r.Host = "bastion.example"
		if https {
			r.TLS = &tls.ConnectionState{}
		}
		for _, ck := range cookies {
			r.AddCookie(ck)
		}
		if route == "/sessions/:id/ssh" {
			r.Header.Set("Upgrade", "websocket")
			if https {
				r.Header.Set("Origin", "https://bastion.example")
			} else {
				r.Header.Set("Origin", "http://bastion.example")
			}
		}
		c := e.NewContext(r, httptest.NewRecorder())
		c.SetPath(route)
		return GetToken(c)
	}
	host := &http.Cookie{Name: SecureTokenCookieName, Value: "new"}
	legacy := &http.Cookie{Name: TokenCookieName, Value: "old"}
	if got := get("/sessions/:id/ssh", "/sessions/1/ssh", host); got != "new" {
		t.Fatalf("websocket with __Host- cookie: %q", got)
	}
	if got := get("/sessions/:id/download", "/sessions/1/download", host, legacy); got != "new" {
		t.Fatalf("download prefers __Host- cookie: %q", got)
	}
	if got := get("/sessions/:id/download", "/sessions/1/download", legacy); got != "" {
		t.Fatalf("legacy cookie accepted over HTTPS: %q", got)
	}
	if got := get("/sessions/:id/ssh", "/sessions/1/ssh", legacy); got != "" {
		t.Fatalf("legacy cookie accepted for HTTPS websocket: %q", got)
	}
	if got := getVia(false, "/sessions/:id/download", "/sessions/1/download", legacy); got != "old" {
		t.Fatalf("plain HTTP legacy cookie: %q", got)
	}
	if got := getVia(false, "/sessions/:id/ssh", "/sessions/1/ssh", legacy); got != "old" {
		t.Fatalf("plain HTTP websocket legacy cookie: %q", got)
	}

	// 退出：不论是否判断为 HTTPS，两种名称都清除
	for _, https := range []bool{true, false} {
		r := httptest.NewRequest("POST", "/logout", nil)
		if https {
			r.TLS = &tls.ConnectionState{}
		}
		rec = httptest.NewRecorder()
		ClearTokenCookie(e.NewContext(r, rec))
		cks = byName(rec)
		if cks[SecureTokenCookieName] == nil || cks[TokenCookieName] == nil || cks[SecureTokenCookieName].MaxAge >= 0 || !cks[SecureTokenCookieName].Secure {
			t.Fatalf("logout (https=%v) cookies = %+v", https, rec.Result().Cookies())
		}
	}
}

func TestCookieAllowedForShareWebSockets(t *testing.T) {
	for _, r := range []string{"/session-shares/:id/ssh", "/session-shares/:id/tunnel"} {
		if !cookieWebSocketRoutes[r] {
			t.Fatalf("%s must accept the cookie token", r)
		}
	}
}
