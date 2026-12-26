// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package abi

import (
	"github.com/labstack/echo/v4"
	"next-terminal/server/api"
	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"next-terminal/server/dto"
	"next-terminal/server/global/cache"
	"next-terminal/server/model"
)

type Abi struct {
}

func (r *Abi) Fail(c echo.Context, code int, message string) error {
	return c.JSON(200, maps.Map{
		"code":    code,
		"message": message,
	})
}

func (r *Abi) FailWithData(c echo.Context, code int, message string, data interface{}) error {
	return c.JSON(200, maps.Map{
		"code":    code,
		"message": message,
		"data":    data,
	})
}

func (r *Abi) Success(c echo.Context, data interface{}) error {
	return c.JSON(200, maps.Map{
		"code":    1,
		"message": "success",
		"data":    data,
	})
}

// GetToken 与 api.GetToken 一致：不接受查询参数中的令牌（会进入访问日志）
func (r *Abi) GetToken(c echo.Context) string {
	return api.GetToken(c)
}

func (r *Abi) GetCurrentAccount(c echo.Context) (*model.User, bool) {
	token := r.GetToken(c)
	get, b := cache.TokenManager.Get(token)
	if b {
		return get.(dto.Authorization).User, true
	}
	return nil, false
}

func (r *Abi) HasPermission(c echo.Context, owner string) bool {
	// 检测是否登录
	account, found := r.GetCurrentAccount(c)
	if !found {
		return false
	}
	// 检测是否为管理人员
	if nt.TypeAdmin == account.Type {
		return true
	}
	// 检测是否为所有者
	if owner == account.ID {
		return true
	}
	return false
}
