// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package app

import (
	"regexp"
	"testing"

	"next-terminal/server/service"
)

var paramPattern = regexp.MustCompile(`:[^/]+`)

// 菜单数据里保留的、本版本没有实现的功能（命令过滤、批量执行），不检查
var notImplemented = regexp.MustCompile(`^/(command-filters|command-filter-rules|term)(/|$)`)

// 角色权限按“方法 + 路径”校验，菜单里声明的每条权限都必须对应一个真实路由，
// 否则拥有该菜单的角色会被误拒（或声明本身写错了）。
func TestMenuPermissionsMatchRoutes(t *testing.T) {
	e := setupRoutes()
	routes := map[string]bool{}
	for _, r := range e.Routes() {
		routes[r.Method+" "+paramPattern.ReplaceAllString(r.Path, ":")] = true
	}
	for _, menu := range service.DefaultMenu {
		for _, p := range menu.Permissions {
			if notImplemented.MatchString(p.Path) {
				continue
			}
			key := p.Method + " " + paramPattern.ReplaceAllString(p.Path, ":")
			switch {
			case enterpriseOnly[key] && routes[key]:
				t.Errorf("menu %s: %s %s is enterprise only but is routed in this build", menu.ID, p.Method, p.Path)
			case !enterpriseOnly[key] && !routes[key]:
				t.Errorf("menu %s: permission %s %s has no matching route", menu.ID, p.Method, p.Path)
			}
		}
	}
}

func TestMenuPermissionRequiresMethod(t *testing.T) {
	if err := service.MenuService.Init(); err != nil {
		t.Fatal(err)
	}
	// user-detail 只有查看权限
	perms := service.MenuService.GetPermissionByMenu("user-detail")
	allows := func(method, path string) bool {
		for _, p := range perms {
			if p.Allows(method, path) {
				return true
			}
		}
		return false
	}
	if !allows("GET", "/users/abc") {
		t.Fatal("GET /users/:id should be allowed")
	}
	if allows("PUT", "/users/abc") || allows("DELETE", "/users/abc") {
		t.Fatal("view-only permission must not allow PUT/DELETE on the same path")
	}
}
