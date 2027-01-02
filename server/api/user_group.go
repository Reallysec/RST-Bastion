// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"next-terminal/server/common/maps"
	"next-terminal/server/model"
	"strconv"
	"strings"

	"next-terminal/server/dto"
	"next-terminal/server/repository"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
)

type UserGroupApi struct{}

func (userGroupApi UserGroupApi) UserGroupCreateEndpoint(c echo.Context) error {
	var item model.UserGroup
	if err := c.Bind(&item); err != nil {
		return err
	}

	if _, err := service.UserGroupService.Create(Ctx(c), item.Name, item.Members); err != nil {
		return err
	}

	return Success(c, item)
}

func (userGroupApi UserGroupApi) UserGroupPagingEndpoint(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	name := c.QueryParam("name")

	order := c.QueryParam("order")
	field := c.QueryParam("field")

	items, total, err := repository.UserGroupRepository.Find(Ctx(c), pageIndex, pageSize, name, order, field)
	if err != nil {
		return err
	}

	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}

func (userGroupApi UserGroupApi) UserGroupUpdateEndpoint(c echo.Context) error {
	id := c.Param("id")

	var item model.UserGroup
	if err := c.Bind(&item); err != nil {
		return err
	}

	account, _ := GetCurrentAccount(c)
	if err := service.UserGroupService.Update(Ctx(c), account.ID, id, item.Name, item.Members); err != nil {
		return err
	}

	return Success(c, nil)
}

func (userGroupApi UserGroupApi) UserGroupDeleteEndpoint(c echo.Context) error {
	ids := c.Param("id")
	account, _ := GetCurrentAccount(c)
	split := strings.Split(ids, ",")
	for i := range split {
		userId := split[i]
		if err := service.UserGroupService.DeleteById(Ctx(c), account.ID, userId); err != nil {
			return err
		}
	}

	return Success(c, nil)
}

func (userGroupApi UserGroupApi) UserGroupGetEndpoint(c echo.Context) error {
	id := c.Param("id")

	item, err := repository.UserGroupRepository.FindById(Ctx(c), id)
	if err != nil {
		return err
	}

	members, err := repository.UserGroupMemberRepository.FindByUserGroupId(Ctx(c), id)
	if err != nil {
		return err
	}

	userGroup := dto.UserGroup{
		Id:      item.ID,
		Name:    item.Name,
		Created: item.Created,
		Members: members,
	}

	return Success(c, userGroup)
}

func (userGroupApi UserGroupApi) UserGroupAllEndpoint(c echo.Context) error {
	userGroups, err := repository.UserGroupRepository.FindAll(Ctx(c))
	if err != nil {
		return err
	}
	return Success(c, userGroups)
}
