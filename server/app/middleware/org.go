// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package middleware

import (
	"strings"

	"next-terminal/server/common/orgctx"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
)

// orgContextKey echo.Context 中保存当前组织 ID 的键
const orgContextKey = "orgId"

// OrgHeader 选择当前组织的请求头；WebSocket 与下载链接用查询参数 orgId
const OrgHeader = "X-Org-Id"

// resolveOrg 确定请求的当前组织（docs/MULTI_ORG.md 3.1）。
// 用户自己的会话接入接口（隧道、文件操作等，见 allowUrls）按会话所在组织：WebSocket 不能带请求头，
// 会话也可能在切换组织之前创建；仍要求用户能进入该组织
func resolveOrg(c echo.Context, uri string, user *model.User) (string, bool, error) {
	requested := c.Request().Header.Get(OrgHeader)
	if requested == "" {
		requested = c.QueryParam("orgId")
	}
	if strings.HasPrefix(uri, "/sessions/:id/") && isAllowUrl(uri) {
		if s, err := repository.SessionRepository.FindById(orgctx.Background(), c.Param("id")); err == nil &&
			s.Creator == user.ID && service.OrgService.CanEnter(s.OrgId, user.ID) {
			return s.OrgId, false, nil
		}
	}
	return service.OrgService.Resolve(user, requested, c.Request().Method)
}

func isAllowUrl(uri string) bool {
	for _, u := range allowUrls {
		if _, ok := u.Match(uri); ok {
			return true
		}
	}
	return false
}
