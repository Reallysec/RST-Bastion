// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package app

import (
	"net/http/httptest"
	"testing"

	"github.com/labstack/echo/v4"
)

func TestRouteRequest(t *testing.T) {
	root := map[string]bool{"/favicon.svg": true}
	cases := []struct {
		name, method, path, accept, upgrade, want string
	}{
		{"api prefix", "GET", "/api/assets/paging", "application/json", "", "/assets/paging"},
		{"api root", "GET", "/api", "*/*", "", "/"},
		{"page navigation shares api path", "GET", "/assets", "text/html,application/xhtml+xml", "", "/"},
		{"deep page navigation", "GET", "/sessions/online", "text/html", "", "/"},
		{"legacy api client", "GET", "/assets", "*/*", "", "/assets"},
		{"legacy api post", "POST", "/login", "text/html", "", "/login"},
		{"websocket", "GET", "/api/sessions/1/ssh", "text/html", "websocket", "/sessions/1/ssh"},
		{"legacy websocket", "GET", "/sessions/1/ssh", "text/html", "websocket", "/sessions/1/ssh"},
		{"static asset", "GET", "/static/index-abc.js", "text/html", "", "/static/index-abc.js"},
		{"root file", "GET", "/favicon.svg", "text/html", "", "/favicon.svg"},
	}
	for _, c := range cases {
		e := echo.New()
		req := httptest.NewRequest(c.method, c.path, nil)
		req.Header.Set("Accept", c.accept)
		if c.upgrade != "" {
			req.Header.Set("Upgrade", c.upgrade)
		}
		var got string
		h := routeRequest(root)(func(ctx echo.Context) error {
			got = ctx.Request().URL.Path
			return nil
		})
		_ = h(e.NewContext(req, httptest.NewRecorder()))
		if got != c.want {
			t.Errorf("%s: %s %s => %q, want %q", c.name, c.method, c.path, got, c.want)
		}
	}
}
