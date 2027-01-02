// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"

	"next-terminal/server/common/nt"
	"next-terminal/server/repository"
)

// setDbProperty 直接改库里的配置项，空值表示删除；测试结束后还原
func setDbProperty(t *testing.T, name, value string) {
	t.Helper()
	write := func(v string) {
		var err error
		if v == "" {
			err = repository.PropertyRepository.DeleteByName(tctx, name)
		} else {
			err = PropertyService.Update(map[string]interface{}{name: v})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	old := repository.PropertyRepository.FindAllMap(tctx)[name]
	write(value)
	t.Cleanup(func() { write(old) })
}

// 只有新建用户权限的人可以建一个没有角色的管理员，重启后不能变成系统管理员；很早的版本升级上来的管理员仍要补上角色
func TestInitUserPromotesOnlyOnce(t *testing.T) {
	if err := PropertyService.InitProperties(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, version, inited string
		promoted              bool
	}{
		{"1.4、1.5 升级上来，旧版本每次启动都补过", "v1.3.9", "", false},
		{"已经补过", "v1.3.9", "true", false},
		{"已经补过，版本号丢失", "", "true", false},
		{"很早的版本，没有记录版本号", "", "", true},
		{"很早的版本", "v1.2.7", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			setDbProperty(t, "version", c.version)
			setDbProperty(t, "admin-roles-inited", c.inited)
			user := modelUser("norole")
			user.Type = nt.TypeAdmin
			id, err := UserService.CreateUser(tctx, user)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = UserService.DeleteUserById(id) })
			if err := UserService.InitUser(); err != nil {
				t.Fatal(err)
			}
			if !PropertyService.Bool(PropAdminRolesInited) {
				t.Error("没有记录已经补过")
			}
			if got := OrgService.IsSystemAdmin(id); got != c.promoted {
				t.Errorf("系统管理员 = %v，应为 %v", got, c.promoted)
			}
			// 之后再建的，重启后都不补
			later := modelUser("norole-later")
			later.Type = nt.TypeAdmin
			laterId, err := UserService.CreateUser(tctx, later)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = UserService.DeleteUserById(laterId) })
			if err := UserService.InitUser(); err != nil {
				t.Fatal(err)
			}
			if OrgService.IsSystemAdmin(laterId) {
				t.Error("新建的无角色管理员在重启后成了系统管理员")
			}
		})
	}
}
