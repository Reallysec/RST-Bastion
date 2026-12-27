// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"next-terminal/server/common/maps"
	"strconv"
	"strings"

	"next-terminal/server/repository"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
)

type LoginLogApi struct{}

func (api LoginLogApi) LoginLogPagingEndpoint(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	username := c.QueryParam("username")
	clientIp := c.QueryParam("clientIp")
	state := c.QueryParam("state")

	items, total, err := repository.LoginLogRepository.Find(Ctx(c), pageIndex, pageSize, username, clientIp, state)

	if err != nil {
		return err
	}

	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}

func (api LoginLogApi) LoginLogDeleteEndpoint(c echo.Context) error {
	if service.AuditDeleteLocked() {
		return Fail(c, -1, auditLockedMessage)
	}
	ids := c.Param("id")
	tokens := strings.Split(ids, ",")
	if err := service.UserService.DeleteLoginLogs(tokens); err != nil {
		return err
	}

	return Success(c, nil)
}

// LoginLogLogoutEndpoint 让所选的登录立即下线，保留登录日志
func (api LoginLogApi) LoginLogLogoutEndpoint(c echo.Context) error {
	if err := service.UserService.LogoutLogins(strings.Split(c.Param("id"), ",")); err != nil {
		return err
	}
	return Success(c, nil)
}

func (api LoginLogApi) LoginLogClearEndpoint(c echo.Context) error {
	if service.AuditDeleteLocked() {
		return Fail(c, -1, auditLockedMessage)
	}
	loginLogs, err := repository.LoginLogRepository.FindAllLoginLogs(Ctx(c))
	if err != nil {
		return err
	}
	var tokens = make([]string, 0)
	for i := range loginLogs {
		tokens = append(tokens, loginLogs[i].ID)
	}

	if err := service.UserService.DeleteLoginLogs(tokens); err != nil {
		return err
	}
	return Success(c, nil)
}
