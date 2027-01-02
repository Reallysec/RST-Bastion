// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"
	"time"

	"next-terminal/server/common/orgctx"
	"next-terminal/server/dto"
	"next-terminal/server/model"
	"next-terminal/server/utils"
)

// 开通多组织时，恢复带成员的用户组要在同一事务里检查组织成员：曾经另开连接查询，SQLite 下恢复一直不返回
func TestBackupRestoresUserGroupMembersWithMultiOrg(t *testing.T) {
	old := multiOrgLicensed
	multiOrgLicensed = func() bool { return true }
	t.Cleanup(func() { multiOrgLicensed = old })

	name := "bk-" + utils.UUID()[:8]
	b := &dto.Backup{
		Users:      []model.User{{ID: "old-user", Username: name, Nickname: name, Type: "user"}},
		OrgMembers: []model.OrgMember{{OrgId: orgctx.DefaultOrgID, UserId: "old-user"}},
		UserGroups: []model.UserGroup{{ID: "old-group", Name: name, OrgId: orgctx.DefaultOrgID, Members: []string{"old-user"}}},
	}
	done := make(chan error, 1)
	go func() {
		_, err := BackupService.Import(tctx, b)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("恢复没有返回")
	}
	var user model.User
	tdb().Where("username = ?", name).First(&user)
	var group model.UserGroup
	tdb().Where("name = ?", name).First(&group)
	var n int64
	tdb().Model(&model.UserGroupMember{}).Where("user_group_id = ? and user_id = ?", group.ID, user.ID).Count(&n)
	if user.ID == "" || group.ID == "" || n != 1 {
		t.Errorf("用户 %q，用户组 %q，成员数 %d", user.ID, group.ID, n)
	}
}
