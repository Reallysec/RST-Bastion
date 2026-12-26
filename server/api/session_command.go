// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"strconv"

	"next-terminal/server/common/maps"
	"next-terminal/server/repository"

	"github.com/labstack/echo/v4"
)

type SessionCommandApi struct{}

func (api SessionCommandApi) PagingEndpoint(c echo.Context) error {
	return api.paging(c, c.QueryParam("sessionId"))
}

// SessionPagingEndpoint 单个会话的命令记录
func (api SessionCommandApi) SessionPagingEndpoint(c echo.Context) error {
	return api.paging(c, c.Param("id"))
}

func (api SessionCommandApi) paging(c echo.Context, sessionId string) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	items, total, err := repository.SessionCommandRepository.Find(Ctx(c), pageIndex, pageSize,
		sessionId, c.QueryParam("userId"), c.QueryParam("assetId"), c.QueryParam("keyword"), c.QueryParam("order"))
	if err != nil {
		return err
	}
	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}
