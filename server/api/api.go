// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"context"
	"errors"
	"strconv"

	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/dto"
	"next-terminal/server/global/cache"
	"next-terminal/server/model"

	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

func Fail(c echo.Context, code int, message string) error {
	return c.JSON(200, maps.Map{
		"code":    code,
		"message": message,
	})
}

func FailWithData(c echo.Context, code int, message string, data interface{}) error {
	return c.JSON(200, maps.Map{
		"code":    code,
		"message": message,
		"data":    data,
	})
}

func Success(c echo.Context, data interface{}) error {
	return c.JSON(200, maps.Map{
		"code":    1,
		"message": "success",
		"data":    data,
	})
}

func GetToken(c echo.Context) string {
	token := c.Request().Header.Get(nt.Token)
	if len(token) > 0 {
		return token
	}
	// 浏览器无法设置请求头的场景（WebSocket 握手、原生文件下载）用 HttpOnly Cookie 携带令牌，见 token_cookie.go。
	// 令牌不再接受放在查询参数里：URL 会进入代理和访问日志、浏览器历史与 Referer。
	if cookieTokenAllowed(c) {
		return tokenFromCookie(c)
	}
	return ""
}

func GetCurrentAccount(c echo.Context) (*model.User, bool) {
	token := GetToken(c)
	get, b := cache.TokenManager.Get(token)
	if b {
		return get.(dto.Authorization).User, true
	}
	return nil, false
}

// maskSecrets 去掉密码、私钥、私钥口令，只返回是否已设置（xxxSet），密钥不离开服务端。
func maskSecrets(m map[string]interface{}) map[string]interface{} {
	for _, k := range []string{"password", "privateKey", "passphrase"} {
		if v, _ := m[k].(string); v != "" && v != "-" {
			m[k+"Set"] = true
		}
		m[k] = ""
	}
	return m
}

// Ctx 当前请求的组织作用域（docs/MULTI_ORG.md）。不随请求结束而取消，与原来的 Ctx(c) 行为一致
func Ctx(c echo.Context) context.Context {
	return orgctx.Detach(c.Request().Context())
}

// notFoundOr 记录不存在（含不属于当前组织）时返回 404，其他错误交给全局错误处理
func notFoundOr(c echo.Context, err error, msg string) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Fail(c, 404, msg)
	}
	return err
}

func pageArgs(c echo.Context) (int, int) {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	return pageIndex, pageSize
}

func currentUser(c echo.Context) (*model.User, error) {
	u, ok := GetCurrentAccount(c)
	if !ok || u == nil {
		return nil, echo.NewHTTPError(401)
	}
	return u, nil
}
