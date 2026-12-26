// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"next-terminal/server/config"
	"next-terminal/server/log"

	"github.com/labstack/echo/v4"
)

// trustedProxies 解析 server.trusted-proxies（条目很少，每次解析，配置变化无需缓存失效）
func trustedProxies() []*net.IPNet {
	if config.GlobalCfg == nil || config.GlobalCfg.Server == nil {
		return nil
	}
	nets, _ := config.ParseTrustedProxies(config.GlobalCfg.Server.TrustedProxies)
	return nets
}

// fromTrustedProxy 请求的 TCP 对端是否为 server.trusted-proxies 中配置的反向代理
func fromTrustedProxy(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, n := range trustedProxies() {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// RequestScheme 返回浏览器访问时使用的协议（http / https）。
// echo 的 c.Scheme() 无条件信任 X-Forwarded-Proto 等请求头，任何客户端都能伪造；
// 这里只有请求来自可信反向代理（server.trusted-proxies）时才读取这些请求头，与 X-Forwarded-For 的处理一致。
func RequestScheme(c echo.Context) string {
	r := c.Request()
	if r.TLS != nil {
		return "https"
	}
	if fromTrustedProxy(r) {
		if v := forwardedScheme(r); v != "" {
			return v
		}
	}
	if schemeMismatch(r) {
		untrustedHTTPSWarning.Do(func() {
			log.Warn("浏览器经 HTTPS 访问，但请求来自不在 server.trusted-proxies 中的反向代理，已忽略其 X-Forwarded-Proto/X-Forwarded-For："+
				"客户端 IP 记为代理地址、不发送 HSTS；未设置外部访问地址时，单点登录回调与通行密钥会按 http 生成而失败。"+
				"请把反向代理地址加入 server.trusted-proxies，并在系统设置中填写外部访问地址", log.String("remote", r.RemoteAddr))
		})
	}
	return "http"
}

var untrustedHTTPSWarning sync.Once

// schemeMismatch 浏览器看起来经 HTTPS 访问（转发头声明 https，或同一主机的 Origin/Referer 是 https），
// 但对端不是可信代理、本服务按 http 处理。只用于提示和 Cookie 的 Secure 属性，不用于安全判断
func schemeMismatch(r *http.Request) bool {
	if r.TLS != nil || fromTrustedProxy(r) {
		return false
	}
	if forwardedScheme(r) == "https" {
		return true
	}
	for _, h := range []string{echo.HeaderOrigin, "Referer"} {
		if u, err := url.Parse(r.Header.Get(h)); err == nil && u.Scheme == "https" && strings.EqualFold(u.Host, r.Host) {
			return true
		}
	}
	return false
}

// ProxySchemeMismatch 本次请求是否存在 schemeMismatch 的情况（系统设置页据此提示管理员配置可信代理）
func ProxySchemeMismatch(c echo.Context) bool {
	return schemeMismatch(c.Request())
}

// forwardedScheme 反向代理请求头中声明的协议，没有时返回空（调用方负责判断对端是否可信）。
// X-Forwarded-Proto 有多个值时取最右侧的：那是离本服务最近的（可信）代理追加的，左侧的可能来自客户端
func forwardedScheme(r *http.Request) string {
	if v := r.Header.Values(echo.HeaderXForwardedProto); len(v) > 0 {
		parts := strings.Split(v[len(v)-1], ",")
		return strings.ToLower(strings.TrimSpace(parts[len(parts)-1]))
	}
	if v := r.Header.Get(echo.HeaderXForwardedProtocol); v != "" {
		return strings.ToLower(strings.TrimSpace(v))
	}
	if r.Header.Get(echo.HeaderXForwardedSsl) == "on" {
		return "https"
	}
	if v := r.Header.Get(echo.HeaderXUrlScheme); v != "" {
		return strings.ToLower(strings.TrimSpace(v))
	}
	return ""
}

// IsHTTPS 浏览器是否经 HTTPS 访问（用于 Cookie 的 Secure 属性等）
func IsHTTPS(c echo.Context) bool {
	return RequestScheme(c) == "https"
}

// hstsValue 一年；不加 includeSubDomains，避免影响同域名下的其他服务
const hstsValue = "max-age=31536000"

// HSTS 经 HTTPS 访问（直接 TLS，或经 server.trusted-proxies 中的代理）且 server.hsts 开启时发送 Strict-Transport-Security。
// 不用 echo Secure 中间件的 HSTSMaxAge：它无条件信任 X-Forwarded-Proto
func HSTS(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		if config.GlobalCfg != nil && config.GlobalCfg.Server != nil && config.GlobalCfg.Server.HSTS && IsHTTPS(c) {
			c.Response().Header().Set(echo.HeaderStrictTransportSecurity, hstsValue)
		}
		return next(c)
	}
}
