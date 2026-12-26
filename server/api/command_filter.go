// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"fmt"
	"strconv"
	"strings"

	"next-terminal/server/common"
	"next-terminal/server/common/maps"
	"next-terminal/server/license"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/labstack/echo/v4"
)

// CommandFilterApi 命令过滤器与规则管理（路径与 menu_default_data 中的 command-filter 菜单权限一致）
type CommandFilterApi struct{}

func (api CommandFilterApi) AllEndpoint(c echo.Context) error {
	items, err := repository.CommandFilterRepository.FindAll(Ctx(c))
	if err != nil {
		return err
	}
	return Success(c, items)
}

func (api CommandFilterApi) PagingEndpoint(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	items, total, err := repository.CommandFilterRepository.Find(Ctx(c), pageIndex, pageSize,
		c.QueryParam("name"), c.QueryParam("order"), c.QueryParam("field"))
	if err != nil {
		return err
	}
	return Success(c, maps.Map{"total": total, "items": items})
}

type commandFilterBody struct {
	Name string `json:"name"`
}

func (api CommandFilterApi) CreateEndpoint(c echo.Context) error {
	var body commandFilterBody
	if err := c.Bind(&body); err != nil {
		return err
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		return Fail(c, -1, "请填写名称")
	}
	item := model.CommandFilter{ID: utils.UUID(), Name: name, Created: common.NowJsonTime()}
	if err := repository.CommandFilterRepository.Create(Ctx(c), &item); err != nil {
		return err
	}
	return Success(c, item)
}

// GetEndpoint 过滤器及其全部规则（按优先级排序）
func (api CommandFilterApi) GetEndpoint(c echo.Context) error {
	id := c.Param("id")
	item, err := repository.CommandFilterRepository.FindById(Ctx(c), id)
	if err != nil {
		return err
	}
	rules, err := repository.CommandFilterRepository.FindRules(Ctx(c), id)
	if err != nil {
		return err
	}
	return Success(c, maps.Map{"id": item.ID, "name": item.Name, "created": item.Created, "rules": rules})
}

func (api CommandFilterApi) UpdateEndpoint(c echo.Context) error {
	var body commandFilterBody
	if err := c.Bind(&body); err != nil {
		return err
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		return Fail(c, -1, "请填写名称")
	}
	if err := repository.CommandFilterRepository.UpdateName(Ctx(c), c.Param("id"), name); err != nil {
		return err
	}
	return Success(c, nil)
}

// DeleteEndpoint 被资产授权引用的过滤器不能删除：删除后这些授权会失去命令限制
func (api CommandFilterApi) DeleteEndpoint(c echo.Context) error {
	ids := strings.Split(c.Param("id"), ",")
	for _, id := range ids {
		n, err := repository.CommandFilterRepository.CountAuthorisedRefs(Ctx(c), id)
		if err != nil {
			return err
		}
		if n > 0 {
			item, _ := repository.CommandFilterRepository.FindById(Ctx(c), id)
			return Fail(c, -1, fmt.Sprintf("命令过滤器「%s」正被 %d 条资产授权使用，请先在授权中解除绑定", item.Name, n))
		}
	}
	for _, id := range ids {
		if err := repository.CommandFilterRepository.DeleteById(Ctx(c), id); err != nil {
			return notFoundOr(c, err, "命令过滤器不存在")
		}
	}
	return Success(c, nil)
}

func (api CommandFilterApi) RuleGetEndpoint(c echo.Context) error {
	rule, err := repository.CommandFilterRepository.FindRuleById(Ctx(c), c.Param("id"))
	if err != nil {
		return notFoundOr(c, err, "规则不存在")
	}
	return Success(c, rule)
}

func (api CommandFilterApi) RuleCreateEndpoint(c echo.Context) error {
	var rule model.CommandFilterRule
	if err := c.Bind(&rule); err != nil {
		return err
	}
	if _, err := repository.CommandFilterRepository.FindById(Ctx(c), rule.CommandFilterId); err != nil {
		return Fail(c, -1, "命令过滤器不存在")
	}
	if err := service.CommandFilterService.ValidateRule(&rule); err != nil {
		return Fail(c, -1, err.Error())
	}
	if err := requireReviewLicense(rule.Action, ""); err != nil {
		return Fail(c, -1, err.Error())
	}
	rule.ID = utils.UUID()
	rule.Created = common.NowJsonTime()
	if err := repository.CommandFilterRepository.CreateRule(Ctx(c), &rule); err != nil {
		return err
	}
	return Success(c, rule)
}

func (api CommandFilterApi) RuleUpdateEndpoint(c echo.Context) error {
	id := c.Param("id")
	existing, err := repository.CommandFilterRepository.FindRuleById(Ctx(c), id)
	if err != nil {
		return notFoundOr(c, err, "规则不存在")
	}
	var rule model.CommandFilterRule
	if err := c.Bind(&rule); err != nil {
		return err
	}
	if err := service.CommandFilterService.ValidateRule(&rule); err != nil {
		return Fail(c, -1, err.Error())
	}
	if err := requireReviewLicense(rule.Action, existing.Action); err != nil {
		return Fail(c, -1, err.Error())
	}
	rule.ID = existing.ID
	rule.CommandFilterId = existing.CommandFilterId
	if err := repository.CommandFilterRepository.UpdateRule(Ctx(c), &rule); err != nil {
		return err
	}
	return Success(c, nil)
}

func (api CommandFilterApi) RuleDeleteEndpoint(c echo.Context) error {
	for _, id := range strings.Split(c.Param("id"), ",") {
		if err := repository.CommandFilterRepository.DeleteRuleById(Ctx(c), id); err != nil {
			return notFoundOr(c, err, "规则不存在")
		}
	}
	return Success(c, nil)
}

// requireReviewLicense 复核动作属于专业版功能：新建或改成复核时需要授权；
// 已有规则保持原动作时可以照常修改（如停用），授权失效不锁已有数据
func requireReviewLicense(action, previous string) error {
	if action != model.CommandRuleReview || action == previous {
		return nil
	}
	return license.Require(license.FeatureCommandReview)
}
