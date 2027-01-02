// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"net/http"
	"strings"
	"testing"

	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"
)

// MySQL 按 ID 查找不区分大小写：换成大写的 ID 不能绕过对超级管理员和本人的限制（scripts/test-mysql.sh 在真实的 MySQL 上运行）
func TestUserIDsMustMatchExactly(t *testing.T) {
	sys := orgctx.Background()
	if err := service.RoleService.Init(); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.UserRepository.FindById(sys, service.SuperAdminID); err != nil {
		if err := repository.UserRepository.Create(sys, &model.User{ID: service.SuperAdminID, Username: "exact-super", Type: nt.TypeAdmin, Status: nt.StatusEnabled}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = repository.UserRepository.DeleteById(sys, service.SuperAdminID) })
	}
	admin := orgUser(t, orgctx.DefaultOrgID, nt.TypeAdmin)
	if err := repository.UserRoleRefRepository.Create(sys, &model.UserRoleRef{ID: utils.UUID(), UserId: admin.ID, RoleId: service.RoleSystemAdmin}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{service.SuperAdminID, admin.ID} {
		before, err := repository.UserRepository.FindById(sys, id)
		if err != nil {
			t.Fatal(err)
		}
		upper := strings.ToUpper(id)
		if _, err := repository.UserRepository.FindById(sys, upper); err == nil {
			t.Errorf("用 %s 查到了用户", upper)
		}
		if service.OrgService.IsMember(orgctx.DefaultOrgID, upper) {
			t.Errorf("%s 被当作组织成员", upper)
		}
		for _, sent := range []string{upper, admin.ID + "," + upper} {
			if r := orgCall(t, UserApi{}.ChangePasswordEndpoint, admin, orgctx.DefaultOrgID, http.MethodPost, "/?password=Exact-Passw0rd-1", "", "id", sent); r.Code == 1 {
				t.Errorf("重置密码 %s 没有被拒绝", sent)
			}
			if r := orgCall(t, UserApi{}.ResetTotpEndpoint, admin, orgctx.DefaultOrgID, http.MethodPost, "/", "", "id", sent); r.Code == 1 {
				t.Errorf("重置双因素 %s 没有被拒绝", sent)
			}
			if r := orgCall(t, UserApi{}.DeleteEndpoint, admin, orgctx.DefaultOrgID, http.MethodDelete, "/", "", "id", sent); r.Code == 1 {
				t.Errorf("删除 %s 没有被拒绝", sent)
			}
		}
		after, err := repository.UserRepository.FindById(sys, id)
		if err != nil || after.Password != before.Password || after.TOTPSecret != before.TOTPSecret {
			t.Errorf("%s 被修改：%v", id, err)
		}
	}
}
