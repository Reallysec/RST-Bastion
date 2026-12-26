// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"net/http"
	"strings"

	"next-terminal/server/common/nt"
	"next-terminal/server/global/cache"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
)

// TokenCookieName 携带登录令牌的 Cookie。
//
// 前端仍用 X-Auth-Token 请求头调用接口；这个 Cookie 只用于浏览器无法设置请求头的两类请求：
// WebSocket 握手（终端、图形隧道、监控）和原生文件下载。原实现把令牌放在这些请求的查询参数里，会进入访问日志。
//
//   - HttpOnly：页面脚本读不到；Secure：浏览器经 HTTPS 访问时设置（见 secureCookie）。
//   - SameSite=Strict：跨站请求不携带。
//   - 只在上述两类请求中被接受（cookieTokenAllowed），其余接口必须带请求头，Cookie 不会让它们受到 CSRF 影响；
//     WebSocket 另外校验 Origin（ws_origin.go）。
//   - 由鉴权中间件在请求头鉴权成功后下发（SyncTokenCookie），因此任何登录方式在第一次调用接口后都会有；退出时清除。
//     API 访问令牌（程序调用）不下发 Cookie，程序调用 WebSocket、下载时放在请求头里即可。
//
// 经 HTTPS 访问时 Cookie 名带 __Host- 前缀（SecureTokenCookieName）：浏览器只接受带 Secure、Path=/、
// 没有 Domain 的该名称 Cookie，子域名或明文 HTTP 页面无法写入或覆盖它。明文 HTTP 访问时仍用 TokenCookieName。
// HTTPS 下不接受旧名称（子域名或明文页面可以写入它）。升级前登录的会话不受影响：前端调用接口用的是请求头，
// 下一次鉴权成功的接口响应就会补发 __Host- Cookie（SyncTokenCookie），并清除旧的。
const TokenCookieName = "bastion_token"

// SecureTokenCookieName 经 HTTPS 访问时使用的 Cookie 名
const SecureTokenCookieName = "__Host-" + TokenCookieName

// tokenFromCookie 读取 Cookie 中的令牌：__Host- 名称只能由 HTTPS 页面写入，总是接受；
// 旧名称只在明文 HTTP 访问时接受
func tokenFromCookie(c echo.Context) string {
	names := []string{SecureTokenCookieName}
	if !secureCookie(c) {
		names = append(names, TokenCookieName)
	}
	for _, name := range names {
		if ck, err := c.Cookie(name); err == nil && ck.Value != "" {
			return ck.Value
		}
	}
	return ""
}

// cookieWebSocketRoutes 接受 Cookie 令牌的 WebSocket 路由（终端、图形隧道及其监控、数据库网页客户端）。
// 新增 WebSocket 接口时要加在这里：浏览器握手不能带请求头，不在这里的路由只会被当作未登录
var cookieWebSocketRoutes = map[string]bool{
	"/worker/db/sessions/:id/ws":   true,
	"/sessions/:id/ssh":            true,
	"/sessions/:id/tunnel":         true,
	"/sessions/:id/ssh-monitor":    true,
	"/sessions/:id/tunnel-monitor": true,
	// 会话共享的加入连接（加入者必须已登录且在邀请名单中，同样校验 Origin）
	"/session-shares/:id/ssh":    true,
	"/session-shares/:id/tunnel": true,
}

// cookieTokenAllowed 只有上述 WebSocket 握手（同源或白名单来源）和 GET 下载接口接受 Cookie 中的令牌
func cookieTokenAllowed(c echo.Context) bool {
	req := c.Request()
	if req.Method != http.MethodGet {
		return false
	}
	if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		return cookieWebSocketRoutes[c.Path()] && checkWebSocketOrigin(req)
	}
	return strings.HasSuffix(c.Path(), "/download")
}

// secureCookie 浏览器是否经 HTTPS 访问，决定 Cookie 的 Secure 属性。
// 除按可信代理判断的协议（scheme.go）外，系统设置的外部访问地址为 https、或请求的 Origin/Referer 为 https 时也设置：
// 部署在 TLS 反向代理后面但没有配置 server.trusted-proxies 时，Cookie 仍然带 Secure（这种情况由 RequestScheme 记警告）。
func secureCookie(c echo.Context) bool {
	if IsHTTPS(c) {
		return true
	}
	r := c.Request()
	if strings.HasPrefix(strings.ToLower(service.PropertyService.ExternalURL()), "https://") {
		return true
	}
	for _, h := range []string{echo.HeaderOrigin, "Referer"} {
		if strings.HasPrefix(strings.ToLower(r.Header.Get(h)), "https://") {
			return true
		}
	}
	return false
}

// SyncTokenCookie 请求头携带的登录令牌鉴权成功后调用：Cookie 不存在或与请求头不一致时重新下发
func SyncTokenCookie(c echo.Context, token string, remember bool) {
	if token == "" || c.Request().Header.Get(nt.Token) != token {
		return
	}
	secure := secureCookie(c)
	name := TokenCookieName
	if secure {
		name = SecureTokenCookieName
	}
	if ck, err := c.Cookie(name); err == nil && ck.Value == token {
		return
	}
	if _, err := c.Cookie(TokenCookieName); secure && err == nil {
		// 改用 __Host- 名称后清除旧 Cookie（旧 Cookie 只以 Path=/、不带 Domain 下发过）。
		// 只在补发新 Cookie 时清除一次，不会每个请求都重复下发
		c.SetCookie(expiredTokenCookie(TokenCookieName, true))
	}
	// Path 必须为 "/"、不能设置 Domain：__Host- 前缀的要求
	cookie := &http.Cookie{
		Name:     name,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	}
	if remember {
		// 与服务端「记住登录」的有效期一致；不记住时为会话 Cookie
		cookie.MaxAge = int(cache.RememberMeExpiration.Seconds())
	}
	c.SetCookie(cookie)
}

// ClearTokenCookie 退出登录时两种名称都清除，不依赖本次对 HTTPS 的判断（判断不准时也不会留下 Cookie）。
// __Host- Cookie 必须带 Secure 浏览器才接受
func ClearTokenCookie(c echo.Context) {
	c.SetCookie(expiredTokenCookie(TokenCookieName, secureCookie(c)))
	c.SetCookie(expiredTokenCookie(SecureTokenCookieName, true))
}

func expiredTokenCookie(name string, secure bool) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	}
}
