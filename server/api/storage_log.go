// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"next-terminal/server/common/maps"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"strconv"

	"github.com/labstack/echo/v4"
)

type StorageLogApi struct {
}

func (api StorageLogApi) PagingEndpoint(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	assetId := c.QueryParam("assetId")
	userId := c.QueryParam("userId")
	action := c.QueryParam("action")

	order := c.QueryParam("order")
	field := c.QueryParam("field")

	items, total, err := repository.StorageLogRepository.Find(Ctx(c), pageIndex, pageSize, assetId, userId, action, order, field)
	if err != nil {
		return err
	}

	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}

func (api StorageLogApi) DeleteEndpoint(c echo.Context) error {
	if service.AuditDeleteLocked() {
		return Fail(c, -1, auditLockedMessage)
	}
	id := c.Param("id")
	if err := repository.StorageLogRepository.DeleteById(Ctx(c), id); err != nil {
		return err
	}
	return Success(c, nil)
}

func (api StorageLogApi) ClearEndpoint(c echo.Context) error {
	if service.AuditDeleteLocked() {
		return Fail(c, -1, auditLockedMessage)
	}
	if err := repository.StorageLogRepository.DeleteAll(Ctx(c)); err != nil {
		return err
	}
	return Success(c, nil)
}
