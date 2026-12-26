// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"net/http"
	"net/url"
	"strings"

	"next-terminal/server/config"
)

// checkWebSocketOrigin 只接受同源或在 server.cors-origins 中逐个列出的来源，防止跨站 WebSocket 劫持。
// cors-origins 中的 "*" 只对普通接口的 CORS 生效，这里忽略：WebSocket 握手会带上 Cookie 中的登录令牌，不能对任意来源开放。
// 没有 Origin 头的请求（非浏览器客户端）放行，仍需通过 token 鉴权。
func checkWebSocketOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	if config.GlobalCfg != nil && config.GlobalCfg.Server != nil {
		for _, allowed := range config.GlobalCfg.Server.CorsOrigins {
			if allowed != "*" && strings.EqualFold(strings.TrimRight(allowed, "/"), origin) {
				return true
			}
		}
	}
	return false
}
