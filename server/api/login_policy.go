// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"strconv"
	"strings"

	"next-terminal/server/common/maps"
	"next-terminal/server/license"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/labstack/echo/v4"
)

type LoginPolicyApi struct{}

func (api LoginPolicyApi) PagingEndpoint(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	name := c.QueryParam("name")
	userId := c.QueryParam("userId")

	order := c.QueryParam("order")
	field := c.QueryParam("field")

	items, total, err := repository.LoginPolicyRepository.Find(Ctx(c), pageIndex, pageSize, name, userId, order, field)
	if err != nil {
		return err
	}

	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}

func (api LoginPolicyApi) GetEndpoint(c echo.Context) error {
	id := c.Param("id")

	item, err := service.LoginPolicyService.FindById(Ctx(c), id)
	if err != nil {
		return err
	}

	return Success(c, item)
}

func (api LoginPolicyApi) CreateEndpoint(c echo.Context) error {
	var item model.LoginPolicy
	if err := c.Bind(&item); err != nil {
		return err
	}
	if item.Rule == service.LoginRuleReview {
		if err := license.Require(license.FeatureTickets); err != nil {
			return Fail(c, -1, err.Error())
		}
	}
	item.ID = utils.UUID()

	if err := service.LoginPolicyService.Create(Ctx(c), &item); err != nil {
		return err
	}
	return Success(c, "")
}

func (api LoginPolicyApi) DeleteEndpoint(c echo.Context) error {
	ids := c.Param("id")
	split := strings.Split(ids, ",")
	if err := service.LoginPolicyService.DeleteByIds(Ctx(c), split); err != nil {
		return err
	}
	return Success(c, nil)
}

func (api LoginPolicyApi) UpdateEndpoint(c echo.Context) error {
	id := c.Param("id")
	var item model.LoginPolicy
	if err := c.Bind(&item); err != nil {
		return err
	}

	// “需要审批”属于专业版功能：改成这一规则时需要授权，已有的审批策略照常可改（如停用）
	if item.Rule == service.LoginRuleReview {
		if old, err := repository.LoginPolicyRepository.FindById(Ctx(c), id); err != nil || old.Rule != service.LoginRuleReview {
			if err := license.Require(license.FeatureTickets); err != nil {
				return Fail(c, -1, err.Error())
			}
		}
	}
	if err := service.LoginPolicyService.UpdateById(Ctx(c), &item, id); err != nil {
		return err
	}
	return Success(c, "")
}

func (api LoginPolicyApi) GetUserPageEndpoint(c echo.Context) error {
	id := c.Param("id")
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	username := c.QueryParam("username")
	nickname := c.QueryParam("nickname")
	mail := c.QueryParam("mail")

	order := c.QueryParam("order")
	field := c.QueryParam("field")

	items, total, err := repository.UserRepository.Find(Ctx(c), pageIndex, pageSize, username, nickname, mail, "", id, order, field)
	if err != nil {
		return err
	}

	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}

func (api LoginPolicyApi) BindEndpoint(c echo.Context) error {
	var items []model.LoginPolicyUserRef
	if err := c.Bind(&items); err != nil {
		return err
	}
	id := c.Param("id")
	if err := service.LoginPolicyService.Bind(Ctx(c), id, items); err != nil {
		return err
	}
	return Success(c, "")
}

func (api LoginPolicyApi) UnbindEndpoint(c echo.Context) error {
	var items []model.LoginPolicyUserRef
	if err := c.Bind(&items); err != nil {
		return err
	}
	id := c.Param("id")
	if err := service.LoginPolicyService.Unbind(Ctx(c), id, items); err != nil {
		return err
	}
	return Success(c, "")
}

func (api LoginPolicyApi) GetUserIdEndpoint(c echo.Context) error {
	id := c.Param("id")
	refs, err := repository.LoginPolicyUserRefRepository.FindByLoginPolicyId(Ctx(c), id)
	if err != nil {
		return err
	}
	var ids = make([]string, 0)
	for _, ref := range refs {
		ids = append(ids, ref.UserId)
	}

	return Success(c, ids)
}
