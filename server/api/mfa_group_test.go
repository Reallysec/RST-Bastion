// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"net/http"
	"testing"

	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"
)

// 按用户组强制多因素认证时，组织管理员不能靠改成员或删除用户组绕过；有系统级角色的管理员可以
func TestMfaGroupNeedsSystemRole(t *testing.T) {
	org := orgctx.DefaultOrgID
	orgAdmin, sysAdmin, member := orgUser(t, org, nt.TypeAdmin), orgUser(t, org, nt.TypeAdmin), orgUser(t, org, nt.TypeUser)
	if err := repository.UserRoleRefRepository.Create(tctx, &model.UserRoleRef{ID: utils.UUID(), UserId: sysAdmin.ID, RoleId: service.RoleSystemAdmin}); err != nil {
		t.Fatal(err)
	}
	newGroup := func() string {
		g, err := service.UserGroupService.Create(tctx, "mfa-"+utils.UUID()[:8], []string{orgAdmin.ID, member.ID})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = repository.UserGroupMemberRepository.DeleteByUserGroupId(tctx, g.ID)
			_ = repository.UserGroupRepository.DeleteById(tctx, g.ID)
		})
		return g.ID
	}
	bound, free := newGroup(), newGroup()
	update := func(u *model.User, id, name string, members string) int {
		return orgCall(t, UserGroupApi{}.UserGroupUpdateEndpoint, u, org, http.MethodPut, "/", `{"name":"`+name+`","members":[`+members+`]}`, "id", id).Code
	}
	remove := func(u *model.User, id string) int {
		return orgCall(t, UserGroupApi{}.UserGroupDeleteEndpoint, u, org, http.MethodDelete, "/", "", "id", id).Code
	}
	both := `"` + orgAdmin.ID + `","` + member.ID + `"`

	setTestProps(t, map[string]interface{}{service.PropMfaEnforce: "selected", service.PropMfaEnforceGroups: bound})
	if update(orgAdmin, bound, utils.UUID(), `"`+member.ID+`"`) == 1 {
		t.Error("组织管理员把自己移出了强制多因素认证的用户组")
	}
	if update(orgAdmin, bound, utils.UUID(), both+`,"`+sysAdmin.ID+`"`) == 1 {
		t.Error("组织管理员把别人加入了强制多因素认证的用户组")
	}
	if remove(orgAdmin, bound) == 1 {
		t.Error("组织管理员删除了强制多因素认证的用户组")
	}
	if ids, _ := repository.UserGroupMemberRepository.FindUserIdsByUserGroupId(tctx, bound); len(ids) != 2 {
		t.Errorf("成员被改动：%v", ids)
	}
	if update(orgAdmin, bound, utils.UUID(), both) != 1 {
		t.Error("只改名称应该允许")
	}
	if update(orgAdmin, free, utils.UUID(), `"`+member.ID+`"`) != 1 || remove(orgAdmin, free) != 1 {
		t.Error("没有用于强制多因素认证的用户组不受影响")
	}
	if update(sysAdmin, bound, utils.UUID(), `"`+member.ID+`"`) != 1 || remove(sysAdmin, bound) != 1 {
		t.Error("系统级管理员应可以调整")
	}
}

func TestMfaGroupUnusedWhenOff(t *testing.T) {
	admin := orgUser(t, orgctx.DefaultOrgID, nt.TypeAdmin)
	g, err := service.UserGroupService.Create(tctx, "mfa-"+utils.UUID()[:8], []string{admin.ID})
	if err != nil {
		t.Fatal(err)
	}
	setTestProps(t, map[string]interface{}{service.PropMfaEnforce: "off", service.PropMfaEnforceGroups: g.ID})
	if env := orgCall(t, UserGroupApi{}.UserGroupDeleteEndpoint, admin, orgctx.DefaultOrgID, http.MethodDelete, "/", "", "id", g.ID); env.Code != 1 {
		t.Errorf("没有按用户组强制时不受影响：%+v", env)
	}
}
