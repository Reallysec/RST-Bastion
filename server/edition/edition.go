// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

// Package edition 是企业版接入核心的扩展点：企业代码在 init 里登记，核心在固定位置调用。
// 核心不引用 server/ee，没有登记时就是社区版。
package edition

import "github.com/labstack/echo/v4"

var (
	routes  []func(*echo.Echo)
	startup []func() error
)

// AddRoutes 登记企业版接口，只能在 init 阶段调用
func AddRoutes(f func(*echo.Echo)) { routes = append(routes, f) }

// MountRoutes 挂载已登记的企业版接口。鉴权与限流等全局中间件由核心统一处理，
// 仅管理员可用的接口仍要自己加 mw.Admin
func MountRoutes(e *echo.Echo) {
	for _, f := range routes {
		f(e)
	}
}

// OnStart 登记启动时执行的步骤（数据库已就绪，尚未开始监听），只能在 init 阶段调用
func OnStart(f func() error) { startup = append(startup, f) }

// Start 依次执行已登记的启动步骤，出错时中止启动
func Start() error {
	for _, f := range startup {
		if err := f(); err != nil {
			return err
		}
	}
	return nil
}
