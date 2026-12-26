// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"strings"

	"next-terminal/server/dto"
	"next-terminal/server/model"

	"github.com/ucarion/urlpath"
)

var MenuService = &menuService{}

// MenuPermission 菜单对应的一个接口权限：方法与路径必须同时匹配。
type MenuPermission struct {
	Method string
	Path   urlpath.Path
}

// Allows 判断请求是否命中该权限。原实现只比较路径、忽略方法，
// 导致只有“查看”权限（GET /users/:id）的角色也能 PUT/DELETE 同一路径。
func (p MenuPermission) Allows(method, path string) bool {
	if !strings.EqualFold(p.Method, method) {
		return false
	}
	_, ok := p.Path.Match(path)
	return ok
}

type menuService struct {
	menuPermissions map[string][]MenuPermission
	treeMenus       []*dto.TreeMenu
}

func (s *menuService) Init() error {

	if s.menuPermissions == nil {
		s.menuPermissions = make(map[string][]MenuPermission)
	}
	// 重载权限路径
	for _, menu := range DefaultMenu {
		var permissions []MenuPermission
		for _, permission := range menu.Permissions {
			permissions = append(permissions, MenuPermission{Method: permission.Method, Path: urlpath.New(permission.Path)})
		}
		s.menuPermissions[menu.ID] = permissions
	}

	// 重载菜单树缓存
	s.treeMenus = nil
	for _, menu := range DefaultMenu {
		if menu.ParentId == "root" {
			p := &dto.TreeMenu{
				Title:    menu.Name,
				Key:      menu.ID,
				Children: getChildren(DefaultMenu, menu.ID),
			}
			s.treeMenus = append(s.treeMenus, p)
		}
	}
	return nil
}

func getChildren(menus []*model.Menu, parentId string) []dto.TreeMenu {
	var children []dto.TreeMenu
	for _, menu := range menus {
		if menu.ParentId == parentId {
			p := dto.TreeMenu{
				Title:    menu.Name,
				Key:      menu.ID,
				Children: getChildren(DefaultMenu, menu.ID),
			}
			children = append(children, p)
		}
	}
	return children
}

func (s *menuService) GetPermissionByMenu(menu string) []MenuPermission {
	return s.menuPermissions[menu]
}

func (s *menuService) GetTreeMenus() []*dto.TreeMenu {
	return s.treeMenus
}

func (s *menuService) GetMenus() (items []string) {
	for _, menu := range DefaultMenu {
		items = append(items, menu.ID)
	}
	return items
}
