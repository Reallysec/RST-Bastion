// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"next-terminal/server/common/maps"
	"next-terminal/server/dto"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"strconv"

	"github.com/labstack/echo/v4"
)

type AuthorisedApi struct {
}

func (api AuthorisedApi) Selected(c echo.Context) error {
	userId := c.QueryParam("userId")
	userGroupId := c.QueryParam("userGroupId")
	assetId := c.QueryParam("assetId")
	key := c.QueryParam("key")

	items, err := repository.AuthorisedRepository.FindAll(Ctx(c), userId, userGroupId, assetId)
	if err != nil {
		return err
	}
	var result = make([]string, 0)
	switch key {
	case "userId":
		for _, item := range items {
			result = append(result, item.UserId)
		}
	case "userGroupId":
		for _, item := range items {
			result = append(result, item.UserGroupId)
		}
	case "assetId":
		for _, item := range items {
			if item.AssetId != "" {
				result = append(result, item.AssetId)
			}
		}
	case "nodeId":
		for _, item := range items {
			if item.NodeId != "" {
				result = append(result, item.NodeId)
			}
		}
	}

	return Success(c, result)
}

func (api AuthorisedApi) Delete(c echo.Context) error {
	id := c.Param("id")
	item, err := repository.AuthorisedRepository.FindById(Ctx(c), id)
	if err != nil {
		return err
	}
	if err := repository.AuthorisedRepository.DeleteById(Ctx(c), id); err != nil {
		return err
	}
	// 取消授权后，已无权访问的在线会话随之断开（节点授权涉及的资产较多，交给会话策略检查）
	if item.NodeId != "" {
		go service.SessionService.EnforceSessionPolicies()
	} else {
		service.SessionService.CloseUnauthorisedSessions(item.AssetId)
	}
	return Success(c, "")
}

func (api AuthorisedApi) PagingAsset(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	assetName := c.QueryParam("assetName")
	userId := c.QueryParam("userId")
	userGroupId := c.QueryParam("userGroupId")

	items, total, err := repository.AuthorisedRepository.FindAssetPage(Ctx(c), pageIndex, pageSize, assetName, userId, userGroupId)
	if err != nil {
		return err
	}

	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}

func (api AuthorisedApi) PagingUser(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	userName := c.QueryParam("userName")
	assetId := c.QueryParam("assetId")

	items, total, err := repository.AuthorisedRepository.FindUserPage(Ctx(c), pageIndex, pageSize, userName, assetId)
	if err != nil {
		return err
	}

	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}

func (api AuthorisedApi) PagingUserGroup(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	userGroupName := c.QueryParam("userGroupName")
	assetId := c.QueryParam("assetId")

	items, total, err := repository.AuthorisedRepository.FindUserGroupPage(Ctx(c), pageIndex, pageSize, userGroupName, assetId)
	if err != nil {
		return err
	}

	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}

func (api AuthorisedApi) AuthorisedAssets(c echo.Context) error {
	var item dto.AuthorisedAsset
	if err := c.Bind(&item); err != nil {
		return err
	}
	if err := service.AuthorisedService.AuthorisedAssets(Ctx(c), &item); err != nil {
		return err
	}
	return Success(c, nil)
}

func (api AuthorisedApi) AuthorisedUsers(c echo.Context) error {
	var item dto.AuthorisedUser
	if err := c.Bind(&item); err != nil {
		return err
	}
	if err := service.AuthorisedService.AuthorisedUsers(Ctx(c), &item); err != nil {
		return err
	}
	return Success(c, nil)
}

func (api AuthorisedApi) AuthorisedUserGroups(c echo.Context) error {
	var item dto.AuthorisedUserGroup
	if err := c.Bind(&item); err != nil {
		return err
	}
	if err := service.AuthorisedService.AuthorisedUserGroups(Ctx(c), &item); err != nil {
		return err
	}
	return Success(c, nil)
}

func (api AuthorisedApi) PagingNode(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	items, total, err := repository.AuthorisedRepository.FindNodePage(Ctx(c), pageIndex, pageSize, c.QueryParam("userId"), c.QueryParam("userGroupId"))
	if err != nil {
		return err
	}
	// 显示完整路径，区分不同上级下的同名节点
	if tree, err := service.AssetNodeService.Tree(Ctx(c)); err == nil {
		paths := map[string]string{}
		for _, n := range tree {
			paths[n.ID] = n.Path
		}
		for i := range items {
			if p := paths[items[i].NodeId]; p != "" {
				items[i].NodeName = p
			}
		}
	}
	return Success(c, maps.Map{"total": total, "items": items})
}

func (api AuthorisedApi) AuthorisedNodes(c echo.Context) error {
	var item dto.AuthorisedNode
	if err := c.Bind(&item); err != nil {
		return err
	}
	if err := service.AuthorisedService.AuthorisedNodes(Ctx(c), &item); err != nil {
		return err
	}
	return Success(c, nil)
}
