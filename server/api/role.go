// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"next-terminal/server/common"
	"next-terminal/server/common/maps"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/service"
	"strconv"
	"strings"

	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"

	"github.com/labstack/echo/v4"
)

type RoleApi struct{}

func (api RoleApi) AllEndpoint(c echo.Context) error {
	// 组织内只列出内置/共享角色与本组织的自定义角色（docs/MULTI_ORG.md）
	var items []model.Role
	var err error
	if org := orgctx.OrgID(Ctx(c)); org != "" {
		items, err = repository.RoleRepository.FindAvailable(Ctx(c), org)
	} else {
		items, err = repository.RoleRepository.FindAll(Ctx(c))
	}
	if err != nil {
		return err
	}
	return Success(c, items)
}

func (api RoleApi) PagingEndpoint(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	name := c.QueryParam("name")
	_type := c.QueryParam("type")

	order := c.QueryParam("order")
	field := c.QueryParam("field")

	items, total, err := repository.RoleRepository.Find(Ctx(c), pageIndex, pageSize, name, _type, orgctx.OrgID(Ctx(c)), order, field)
	if err != nil {
		return err
	}

	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}

func (api RoleApi) GetEndpoint(c echo.Context) error {
	id := c.Param("id")
	if !roleVisible(c, id) {
		return Fail(c, 404, "角色不存在")
	}

	item, err := service.RoleService.FindById(Ctx(c), id)
	if err != nil {
		return err
	}

	return Success(c, item)
}

func (api RoleApi) CreateEndpoint(c echo.Context) error {
	var item model.Role
	if err := c.Bind(&item); err != nil {
		return err
	}
	if menuEscalation(c, item.Menus) {
		return Fail(c, -1, "不能授予自己没有的权限")
	}
	item.ID = utils.UUID()
	item.Created = common.NowJsonTime()
	item.Deletable = true
	item.Modifiable = true
	item.Type = "new"
	// 系统级用户不指定组织时创建共享角色；其余情况一律是当前组织的自定义角色
	account, _ := GetCurrentAccount(c)
	if !(item.OrgId == "" && service.OrgService.HasSystemRole(account.ID)) {
		item.OrgId = orgctx.OrgID(Ctx(c))
		if item.OrgId == "" {
			return Fail(c, -1, service.ErrOrgAllReadOnly.Error())
		}
		item.Menus = stripSystemMenus(item.Menus)
	}

	if err := service.RoleService.Create(Ctx(c), &item); err != nil {
		return err
	}
	return Success(c, "")
}

func (api RoleApi) DeleteEndpoint(c echo.Context) error {
	ids := c.Param("id")
	split := strings.Split(ids, ",")
	for _, id := range split {
		if !roleEditable(c, id) {
			return Fail(c, -1, "不能删除其他组织的角色或共享角色")
		}
	}
	if err := service.RoleService.DeleteByIds(Ctx(c), split, false); err != nil {
		return err
	}
	return Success(c, nil)
}

func (api RoleApi) UpdateEndpoint(c echo.Context) error {
	id := c.Param("id")
	var item model.Role
	if err := c.Bind(&item); err != nil {
		return err
	}
	if !roleEditable(c, id) {
		return Fail(c, -1, "不能修改其他组织的角色或共享角色")
	}
	if existing, err := repository.RoleRepository.FindById(Ctx(c), id); err == nil && existing.OrgId != "" {
		item.Menus = stripSystemMenus(item.Menus)
	}
	item.OrgId = ""
	if menuEscalation(c, item.Menus) {
		return Fail(c, -1, "不能授予自己没有的权限")
	}

	if err := service.RoleService.UpdateById(Ctx(c), &item, id, false); err != nil {
		return err
	}
	return Success(c, "")
}

func (api RoleApi) TreeMenus(c echo.Context) error {
	return Success(c, service.MenuService.GetTreeMenus())
}

// menuEscalation 非超级管理员创建、修改角色时只能勾选自己已有的菜单权限；
// 否则持有「角色-编辑」的管理员可以把任意权限加进自己的角色。
func menuEscalation(c echo.Context, menus []model.RoleMenuRef) bool {
	account, _ := GetCurrentAccount(c)
	if service.UserService.IsSuperAdmin(account.ID) {
		return false
	}
	// 当前组织内的有效菜单（系统级角色 + 本组织角色）
	owned := service.RoleService.EffectiveMenus(Ctx(c), account.ID)
	for _, m := range menus {
		if !owned[m.MenuId] {
			return true
		}
	}
	return false
}

// roleVisible 组织内可见内置/共享角色与本组织的角色；全部组织视图可见所有角色
func roleVisible(c echo.Context, id string) bool {
	role, err := repository.RoleRepository.FindById(Ctx(c), id)
	if err != nil {
		return false
	}
	org := orgctx.OrgID(Ctx(c))
	return role.OrgId == "" || org == "" || role.OrgId == org
}

// roleEditable 共享角色只有系统级用户能改；组织角色只能在所属组织内改
func roleEditable(c echo.Context, id string) bool {
	role, err := repository.RoleRepository.FindById(Ctx(c), id)
	if err != nil {
		return false
	}
	account, _ := GetCurrentAccount(c)
	if role.OrgId == "" {
		return service.OrgService.HasSystemRole(account.ID)
	}
	return role.OrgId == orgctx.OrgID(Ctx(c))
}

// stripSystemMenus 组织角色不能包含系统级菜单
func stripSystemMenus(menus []model.RoleMenuRef) []model.RoleMenuRef {
	out := menus[:0]
	for _, m := range menus {
		if !service.IsSystemOnlyMenu(m.MenuId) {
			out = append(out, m)
		}
	}
	return out
}
