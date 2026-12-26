// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package middleware

import (
	"next-terminal/server/api"
	"next-terminal/server/license"

	"github.com/labstack/echo/v4"
)

// License 未开通增强能力 feature 时拒绝请求（只挂在新增、修改、执行类接口上，已有数据照常可查、可删）
func License(feature string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if err := license.Require(feature); err != nil {
				return api.Fail(c, -1, err.Error())
			}
			return next(c)
		}
	}
}
