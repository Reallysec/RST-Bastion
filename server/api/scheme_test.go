// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"

	"next-terminal/server/config"

	"github.com/labstack/echo/v4"
)

func TestRequestSchemeHonoursTrustedProxies(t *testing.T) {
	old := config.GlobalCfg.Server.TrustedProxies
	defer func() { config.GlobalCfg.Server.TrustedProxies = old }()
	config.GlobalCfg.Server.TrustedProxies = []string{"10.0.0.0/8"}

	e := echo.New()
	cases := []struct {
		name   string
		remote string
		header string
		tls    bool
		want   string
	}{
		{"直连伪造请求头", "203.0.113.5:4000", "https", false, "http"},
		{"可信代理", "10.1.2.3:4000", "https", false, "https"},
		{"可信代理 http", "10.1.2.3:4000", "http", false, "http"},
		{"可信代理无请求头", "10.1.2.3:4000", "", false, "http"},
		{"直连 TLS", "203.0.113.5:4000", "", true, "https"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = tc.remote
		if tc.header != "" {
			req.Header.Set(echo.HeaderXForwardedProto, tc.header)
		}
		if tc.tls {
			req.TLS = &tls.ConnectionState{}
		}
		c := e.NewContext(req, httptest.NewRecorder())
		if got := RequestScheme(c); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}

// HSTS 只在经 HTTPS 访问（直接 TLS 或可信代理声明 https）且开关打开时发送；直连伪造 X-Forwarded-Proto 不发送
func TestHSTSOnlyOverHTTPS(t *testing.T) {
	oldProxies, oldHSTS := config.GlobalCfg.Server.TrustedProxies, config.GlobalCfg.Server.HSTS
	defer func() { config.GlobalCfg.Server.TrustedProxies, config.GlobalCfg.Server.HSTS = oldProxies, oldHSTS }()
	config.GlobalCfg.Server.TrustedProxies = []string{"10.0.0.0/8"}

	e := echo.New()
	run := func(remote, proto string, tlsConn bool) string {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = remote
		if proto != "" {
			req.Header.Set(echo.HeaderXForwardedProto, proto)
		}
		if tlsConn {
			req.TLS = &tls.ConnectionState{}
		}
		rec := httptest.NewRecorder()
		_ = HSTS(func(c echo.Context) error { return nil })(e.NewContext(req, rec))
		return rec.Header().Get(echo.HeaderStrictTransportSecurity)
	}
	config.GlobalCfg.Server.HSTS = true
	if got := run("203.0.113.5:4000", "https", false); got != "" {
		t.Fatalf("spoofed X-Forwarded-Proto got HSTS %q", got)
	}
	if got := run("203.0.113.5:4000", "", false); got != "" {
		t.Fatalf("plain http got HSTS %q", got)
	}
	if got := run("10.1.2.3:4000", "https", false); got != hstsValue {
		t.Fatalf("trusted proxy https: %q", got)
	}
	if got := run("203.0.113.5:4000", "", true); got != hstsValue {
		t.Fatalf("direct TLS: %q", got)
	}
	config.GlobalCfg.Server.HSTS = false
	if got := run("203.0.113.5:4000", "", true); got != "" {
		t.Fatalf("HSTS disabled but sent: %q", got)
	}
}

// 可信代理的 X-Forwarded-Proto 有多个值时取最右侧（离本服务最近的代理追加的）
func TestForwardedProtoRightmost(t *testing.T) {
	old := config.GlobalCfg.Server.TrustedProxies
	defer func() { config.GlobalCfg.Server.TrustedProxies = old }()
	config.GlobalCfg.Server.TrustedProxies = []string{"10.0.0.0/8"}
	e := echo.New()
	scheme := func(values ...string) string {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "10.1.2.3:4000"
		for _, v := range values {
			req.Header.Add(echo.HeaderXForwardedProto, v)
		}
		return RequestScheme(e.NewContext(req, httptest.NewRecorder()))
	}
	if got := scheme("https, http"); got != "http" {
		t.Fatalf("client-supplied leftmost value used: %s", got)
	}
	if got := scheme("http", "https"); got != "https" {
		t.Fatalf("last header line: %s", got)
	}
}

// 浏览器经 HTTPS 访问而对端不是可信代理：提示配置可信代理（系统设置页横幅）；其他站点的 https Referer 不算
func TestProxySchemeMismatch(t *testing.T) {
	old := config.GlobalCfg.Server.TrustedProxies
	defer func() { config.GlobalCfg.Server.TrustedProxies = old }()
	config.GlobalCfg.Server.TrustedProxies = []string{"10.0.0.0/8"}
	e := echo.New()
	check := func(remote string, headers map[string]string) bool {
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = "bastion.example"
		req.RemoteAddr = remote
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		c := e.NewContext(req, httptest.NewRecorder())
		_ = RequestScheme(c)
		return ProxySchemeMismatch(c)
	}
	if !check("172.18.0.1:4000", map[string]string{echo.HeaderXForwardedProto: "https"}) {
		t.Fatal("untrusted proxy with https not flagged")
	}
	if !check("172.18.0.1:4000", map[string]string{echo.HeaderOrigin: "https://bastion.example"}) {
		t.Fatal("https origin on http request not flagged")
	}
	if check("172.18.0.1:4000", map[string]string{"Referer": "https://other.example/x"}) {
		t.Fatal("cross-site referer flagged")
	}
	if check("10.1.2.3:4000", map[string]string{echo.HeaderXForwardedProto: "https"}) {
		t.Fatal("trusted proxy flagged")
	}
	if check("203.0.113.5:4000", nil) {
		t.Fatal("plain http flagged")
	}
}
