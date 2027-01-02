// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"
)

// 只有「用户 - 增加」权限的管理员新建一个没有角色的管理员，重启后不能得到系统管理员
func TestCreateRolelessAdminNotPromoted(t *testing.T) {
	if err := service.PropertyService.InitProperties(); err != nil {
		t.Fatal(err)
	}
	setTestProps(t, map[string]interface{}{"version": "v1.3.9", "admin-roles-inited": ""})
	actor := orgUser(t, orgctx.DefaultOrgID, nt.TypeAdmin)
	if err := repository.UserRoleRefRepository.Create(tctx, &model.UserRoleRef{ID: utils.UUID(), UserId: actor.ID, RoleId: "user-adder"}); err != nil {
		t.Fatal(err)
	}
	name := "roleless-" + utils.UUID()[:8]
	if env := orgCall(t, UserApi{}.CreateEndpoint, actor, orgctx.DefaultOrgID, http.MethodPost, "/users",
		`{"username":"`+name+`","nickname":"x","password":"Passw0rd!x","type":"admin"}`); env.Code != 1 {
		t.Fatalf("create: %+v", env)
	}
	u, err := repository.UserRepository.FindByUsername(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.UserService.DeleteUserById(u.ID) })
	if err := service.UserService.InitUser(); err != nil {
		t.Fatal(err)
	}
	if service.OrgService.IsSystemAdmin(u.ID) {
		t.Fatal("重启后成了系统管理员")
	}
}

// 决定是否补角色的标记与版本号不能经设置接口修改。MySQL 比较名称时不区分大小写、重音和末尾空格
func TestInternalPropertiesReadonly(t *testing.T) {
	setTestProps(t, map[string]interface{}{"version": "v1.3.9", "admin-roles-inited": "true"})
	names := []string{"version", "Version", "version ", "vérsion", "admin-roles-inited", "ADMIN-ROLES-INITED", "admin-roles-inited\t"}
	t.Cleanup(func() {
		for _, k := range names {
			_ = repository.PropertyRepository.DeleteByName(tctx, k)
		}
	})
	for _, k := range names {
		body, _ := json.Marshal(map[string]string{k: "false"})
		if _, env := call(t, PropertyApi{}.PropertyUpdateEndpoint, http.MethodPut, "/properties", string(body)); env.Code != 1 {
			t.Fatalf("%q: %+v", k, env)
		}
		if v := repository.PropertyRepository.FindAllMap(tctx)[k]; v == "false" {
			t.Errorf("%q 被设置接口修改", k)
		}
	}
}
