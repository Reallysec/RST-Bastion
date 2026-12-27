// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"testing"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/labstack/echo/v4"
)

// 打开「禁止手动删除审计记录」后，直接调接口也不能删除或清空；关闭后可以删除
func TestAuditDeleteLocked(t *testing.T) {
	set := func(v string) {
		if err := service.PropertyService.Update(map[string]interface{}{service.PropAuditDeleteLocked: v}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { set("false") })
	admin := orgUser(t, orgctx.DefaultOrgID, nt.TypeAdmin)

	sess := &model.Session{ID: utils.UUID(), Status: nt.Disconnected, ConnectedTime: common.NowJsonTime()}
	if err := repository.SessionRepository.Create(tctx, sess); err != nil {
		t.Fatal(err)
	}
	login := &model.LoginLog{ID: utils.LongUUID(), Username: "locked", State: "0", LoginTime: common.NowJsonTime()}
	if err := repository.LoginLogRepository.Create(tctx, login); err != nil {
		t.Fatal(err)
	}
	file := &model.StorageLog{ID: utils.UUID(), Action: "upload", FileName: "/a", Created: common.NowJsonTime()}
	if err := repository.StorageLogRepository.Create(tctx, file); err != nil {
		t.Fatal(err)
	}

	set("true")
	for name, c := range map[string]struct {
		h      echo.HandlerFunc
		params []string
	}{
		"删除会话":   {SessionApi{}.SessionDeleteEndpoint, []string{"id", sess.ID}},
		"清空会话":   {SessionApi{}.SessionClearEndpoint, nil},
		"删除登录日志": {LoginLogApi{}.LoginLogDeleteEndpoint, []string{"id", login.ID}},
		"清空登录日志": {LoginLogApi{}.LoginLogClearEndpoint, nil},
		"删除文件日志": {StorageLogApi{}.DeleteEndpoint, []string{"id", file.ID}},
		"清空文件日志": {StorageLogApi{}.ClearEndpoint, nil},
	} {
		if env := orgCall(t, c.h, admin, orgctx.DefaultOrgID, "POST", "/", "", c.params...); env.Code == 1 || env.Message != auditLockedMessage {
			t.Errorf("%s 没有被拒绝：%+v", name, env)
		}
	}
	if _, err := repository.SessionRepository.FindById(tctx, sess.ID); err != nil {
		t.Errorf("会话被删除：%v", err)
	}
	if _, err := repository.LoginLogRepository.FindById(tctx, login.ID); err != nil {
		t.Errorf("登录日志被删除：%v", err)
	}
	if _, err := repository.StorageLogRepository.FindById(tctx, file.ID); err != nil {
		t.Errorf("文件日志被删除：%v", err)
	}

	set("false")
	orgCall(t, SessionApi{}.SessionDeleteEndpoint, admin, orgctx.DefaultOrgID, "DELETE", "/", "", "id", sess.ID)
	orgCall(t, LoginLogApi{}.LoginLogDeleteEndpoint, admin, orgctx.DefaultOrgID, "DELETE", "/", "", "id", login.ID)
	orgCall(t, StorageLogApi{}.DeleteEndpoint, admin, orgctx.DefaultOrgID, "DELETE", "/", "", "id", file.ID)
	if _, err := repository.SessionRepository.FindById(tctx, sess.ID); err == nil {
		t.Error("关闭后仍不能删除会话")
	}
	if _, err := repository.LoginLogRepository.FindById(tctx, login.ID); err == nil {
		t.Error("关闭后仍不能删除登录日志")
	}
	if _, err := repository.StorageLogRepository.FindById(tctx, file.ID); err == nil {
		t.Error("关闭后仍不能删除文件日志")
	}
}
