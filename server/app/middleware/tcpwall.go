// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package middleware

import (
	"next-terminal/server/api"
	"next-terminal/server/common/nt"
	"next-terminal/server/global/security"

	"github.com/labstack/echo/v4"
)

func TcpWall(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		// 健康检查给宿主机上的升级助手用（经 Docker 端口映射，来源是网桥地址），不受访问控制限制；只返回 ok 和版本号
		if c.Request().URL.Path == "/healthz" {
			return next(c)
		}
		// c.RealIP() 由 Echo.IPExtractor 决定，只在配置了可信代理时才读取 X-Forwarded-For
		if security.GlobalSecurityManager.Allowed(c.RealIP()) {
			return next(c)
		}
		if c.Request().Header.Get("X-Requested-With") != "" || c.Request().Header.Get(nt.Token) != "" {
			return api.Fail(c, -1, "您的访问请求被拒绝 :(")
		}
		return c.HTML(403, "您的访问请求被拒绝 :(")
	}
}
