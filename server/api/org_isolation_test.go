// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/dto"
	"next-terminal/server/global/cache"
	"next-terminal/server/global/session"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/labstack/echo/v4"
)

// orgCtxFor 以 user 的身份、在组织 orgId 中构造请求（与 mw.Auth 写入的上下文相同）
func orgCtxFor(t *testing.T, user *model.User, orgId, method, target, body string, params ...string) (echo.Context, *httptest.ResponseRecorder) {
	t.Helper()
	token := "test-" + service.NewToken()
	cache.TokenManager.Set(token, dto.Authorization{Token: token, Type: nt.LoginToken, User: user}, time.Minute)
	t.Cleanup(func() { cache.TokenManager.Delete(token) })
	req := httptest.NewRequest(method, target, strings.NewReader(body)).WithContext(orgctx.WithOrg(context.Background(), orgId))
	if body != "" {
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	}
	req.Header.Set(nt.Token, token)
	rec := httptest.NewRecorder()
	c := echo.New().NewContext(req, rec)
	var names, values []string
	for i := 0; i+1 < len(params); i += 2 {
		names, values = append(names, params[i]), append(values, params[i+1])
	}
	if len(names) > 0 {
		c.SetParamNames(names...)
		c.SetParamValues(values...)
	}
	return c, rec
}

func orgCall(t *testing.T, h echo.HandlerFunc, user *model.User, orgId, method, target, body string, params ...string) envelope {
	t.Helper()
	c, rec := orgCtxFor(t, user, orgId, method, target, body, params...)
	if err := h(c); err != nil {
		return envelope{Code: -1, Message: err.Error()}
	}
	var env envelope
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	return env
}

// orgUser 只属于组织 orgId 的用户
func orgUser(t *testing.T, orgId, typ string) *model.User {
	t.Helper()
	u := &model.User{ID: utils.UUID(), Username: "org-" + utils.UUID()[:8], Type: typ, Status: nt.StatusEnabled, Created: common.NowJsonTime()}
	if err := repository.UserRepository.Create(tctx, u); err != nil {
		t.Fatal(err)
	}
	if err := repository.OrgMemberRepository.Add(orgctx.Background(), &model.OrgMember{OrgId: orgId, UserId: u.ID, Created: common.NowJsonTime()}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.UserService.DeleteUserById(u.ID) })
	return u
}

func newOrgId() string { return "org-" + utils.UUID()[:12] }

// 断开在线会话只作用于当前组织的会话
func TestSessionDisconnectIsOrgScoped(t *testing.T) {
	orgA, orgB := newOrgId(), newOrgId()
	ctxB := orgctx.WithOrg(context.Background(), orgB)
	adminA := orgUser(t, orgA, nt.TypeAdmin)
	s := &model.Session{ID: utils.UUID(), Status: nt.Connected, Mode: nt.Native, Protocol: nt.SSH, Creator: "owner-b"}
	if err := repository.SessionRepository.Create(ctxB, s); err != nil {
		t.Fatal(err)
	}
	live := &session.Session{ID: s.ID, Mode: nt.Native, Observer: session.NewObserver(s.ID)}
	session.GlobalSessionManager.Add(live)
	t.Cleanup(func() {
		session.GlobalSessionManager.Del(s.ID)
		_ = repository.SessionRepository.DeleteById(ctxB, s.ID)
	})

	if env := orgCall(t, SessionApi{}.SessionDisconnectEndpoint, adminA, orgA, http.MethodPost, "/", "", "id", s.ID); env.Code != 404 {
		t.Fatalf("disconnect other org: %+v", env)
	}
	if got, _ := repository.SessionRepository.FindById(ctxB, s.ID); got.Status != nt.Connected || session.GlobalSessionManager.GetById(s.ID) == nil {
		t.Fatal("org B session disconnected from org A")
	}
}

// 命令过滤规则（子表）按 ID 访问时先在当前组织内确认所属过滤器；删除其他组织的过滤器不会删掉它的规则
func TestCommandFilterRulesAreOrgScoped(t *testing.T) {
	orgA, orgB := newOrgId(), newOrgId()
	ctxB := orgctx.WithOrg(context.Background(), orgB)
	adminA := orgUser(t, orgA, nt.TypeAdmin)
	f := &model.CommandFilter{ID: utils.UUID(), Name: "f-b", Created: common.NowJsonTime()}
	if err := repository.CommandFilterRepository.Create(ctxB, f); err != nil {
		t.Fatal(err)
	}
	rule := &model.CommandFilterRule{ID: utils.UUID(), CommandFilterId: f.ID, Type: model.CommandRuleTypeCommand, Command: "rm", Action: model.CommandRuleReject, Priority: 1, Enabled: true, Created: common.NowJsonTime()}
	if err := repository.CommandFilterRepository.CreateRule(ctxB, rule); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.CommandFilterRepository.DeleteById(ctxB, f.ID) })
	api := CommandFilterApi{}
	if env := orgCall(t, api.RuleGetEndpoint, adminA, orgA, http.MethodGet, "/", "", "id", rule.ID); env.Code != 404 {
		t.Fatalf("read rule of other org: %+v", env)
	}
	body := `{"type":"command","command":"ls","action":"reject","priority":1,"enabled":false}`
	if env := orgCall(t, api.RuleUpdateEndpoint, adminA, orgA, http.MethodPut, "/", body, "id", rule.ID); env.Code != 404 {
		t.Fatalf("update rule of other org: %+v", env)
	}
	if env := orgCall(t, api.RuleDeleteEndpoint, adminA, orgA, http.MethodDelete, "/", "", "id", rule.ID); env.Code != 404 {
		t.Fatalf("delete rule of other org: %+v", env)
	}
	if env := orgCall(t, api.DeleteEndpoint, adminA, orgA, http.MethodDelete, "/", "", "id", f.ID); env.Code != 404 {
		t.Fatalf("delete filter of other org: %+v", env)
	}
	got, err := repository.CommandFilterRepository.FindRuleById(ctxB, rule.ID)
	if err != nil || got.Command != "rm" || !got.Enabled {
		t.Fatalf("org B rule changed: %+v %v", got, err)
	}
	// 本组织内照常可读
	if env := orgCall(t, api.RuleGetEndpoint, adminA, orgB, http.MethodGet, "/", "", "id", rule.ID); env.Code != 1 {
		t.Fatalf("own org rule: %+v", env)
	}
}

// 计划任务的执行日志（子表）只能经当前组织内的任务访问
func TestJobLogsAreOrgScoped(t *testing.T) {
	orgA, orgB := newOrgId(), newOrgId()
	ctxB := orgctx.WithOrg(context.Background(), orgB)
	adminA := orgUser(t, orgA, nt.TypeAdmin)
	job := &model.Job{ID: utils.UUID(), Name: "job-b", Func: nt.FuncCheckAssetStatusJob, Cron: "0 0 * * * ?", Mode: nt.JobModeAll, Status: nt.JobStatusNotRunning, Created: common.NowJsonTime()}
	if err := repository.JobRepository.Create(ctxB, job); err != nil {
		t.Fatal(err)
	}
	logB := &model.JobLog{ID: utils.UUID(), JobId: job.ID, Message: "secret output", Timestamp: common.NowJsonTime()}
	if err := repository.JobLogRepository.Create(ctxB, logB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = repository.JobLogRepository.DeleteByJobId(ctxB, job.ID)
		_ = repository.JobRepository.DeleteJobById(ctxB, job.ID)
	})
	api := JobApi{}
	if env := orgCall(t, api.JobGetLogsEndpoint, adminA, orgA, http.MethodGet, "/?pageIndex=1&pageSize=10", "", "id", job.ID); env.Code != 404 || strings.Contains(string(env.Data), "secret") {
		t.Fatalf("read job logs of other org: %+v", env)
	}
	if env := orgCall(t, api.JobDeleteLogsEndpoint, adminA, orgA, http.MethodDelete, "/", "", "id", job.ID); env.Code != 404 {
		t.Fatalf("delete job logs of other org: %+v", env)
	}
	if items, total, _ := repository.JobLogRepository.FindByJobId(ctxB, job.ID, 1, 10); total != 1 || len(items) != 1 {
		t.Fatalf("org B job logs changed: %d", total)
	}
	if env := orgCall(t, api.JobGetLogsEndpoint, adminA, orgB, http.MethodGet, "/?pageIndex=1&pageSize=10", "", "id", job.ID); env.Code != 1 {
		t.Fatalf("own org job logs: %+v", env)
	}
}

// 组织内持有部分用户管理权限的自定义角色不能修改权限比自己大的组织管理员；可以修改普通成员
func TestTargetDeniedComparesOrgMenus(t *testing.T) {
	if err := service.RoleService.Init(); err != nil {
		t.Fatal(err)
	}
	org := newOrgId()
	sys := orgctx.Background()
	role := &model.Role{ID: utils.UUID(), Name: "helpdesk-" + utils.UUID()[:6], Type: "custom", OrgId: org, Created: common.NowJsonTime(),
		Menus: []model.RoleMenuRef{{MenuId: "user", Checked: true}, {MenuId: "user-edit", Checked: true}, {MenuId: "user-change-password", Checked: true}, {MenuId: "user-reset-totp", Checked: true}}}
	if err := service.RoleService.Create(sys, role); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.RoleService.DeleteByIds(sys, []string{role.ID}, true) })
	if err := service.RoleService.Init(); err != nil {
		t.Fatal(err)
	}
	helpdesk := orgUser(t, org, nt.TypeAdmin)
	orgAdmin := orgUser(t, org, nt.TypeAdmin)
	member := orgUser(t, org, nt.TypeUser)
	for _, ref := range []model.UserRoleRef{
		{ID: utils.UUID(), UserId: helpdesk.ID, RoleId: role.ID, OrgId: org},
		{ID: utils.UUID(), UserId: orgAdmin.ID, RoleId: service.RoleOrgAdmin, OrgId: org},
	} {
		if err := repository.UserRoleRefRepository.Create(sys, &ref); err != nil {
			t.Fatal(err)
		}
	}
	c, _ := orgCtxFor(t, helpdesk, org, http.MethodPut, "/", "")
	if !targetDenied(c, []string{orgAdmin.ID}) {
		t.Fatal("helpdesk role can manage the org administrator")
	}
	if targetDenied(c, []string{member.ID}) {
		t.Fatal("helpdesk role cannot manage a plain member")
	}
	// 端到端：重置组织管理员的密码被拒绝
	body := `{"password":"N3w-Passw0rd!x"}`
	if env := orgCall(t, UserApi{}.ChangePasswordEndpoint, helpdesk, org, http.MethodPost, "/", body, "id", orgAdmin.ID); env.Code == 1 {
		t.Fatalf("helpdesk reset the org admin password: %+v", env)
	}
}

// 管理员查看、删除用户 SSH 公钥只能针对本组织成员
func TestUserPublicKeysAreOrgScoped(t *testing.T) {
	orgA, orgB := newOrgId(), newOrgId()
	adminA := orgUser(t, orgA, nt.TypeAdmin)
	userB := orgUser(t, orgB, nt.TypeUser)
	key := &model.UserPublicKey{ID: utils.UUID(), UserId: userB.ID, Name: "laptop", KeyType: "ssh-ed25519", PublicKey: "ssh-ed25519 AAAA", Fingerprint: "SHA256:" + utils.UUID(), Created: common.NowJsonTime()}
	if err := repository.UserPublicKeyRepository.Create(tctx, key); err != nil {
		t.Fatal(err)
	}
	if env := orgCall(t, UserApi{}.PublicKeyListEndpoint, adminA, orgA, http.MethodGet, "/", "", "id", userB.ID); env.Code != 404 || strings.Contains(string(env.Data), key.ID) {
		t.Fatalf("list keys of other org user: %+v", env)
	}
	if env := orgCall(t, UserApi{}.PublicKeyDelEndpoint, adminA, orgA, http.MethodDelete, "/", "", "id", userB.ID, "keyId", key.ID); env.Code != 404 {
		t.Fatalf("delete key of other org user: %+v", env)
	}
	if items, _ := repository.UserPublicKeyRepository.FindByUserId(tctx, userB.ID); len(items) != 1 {
		t.Fatal("key of org B user deleted")
	}
}

// 首页的登录统计来自全局登录日志：只有系统级用户能看
func TestOverviewLoginStatsSystemOnly(t *testing.T) {
	org := newOrgId()
	adminA := orgUser(t, org, nt.TypeAdmin)
	ll := &model.LoginLog{ID: utils.UUID(), Username: "someone-else", State: "0", LoginTime: common.NowJsonTime()}
	if err := repository.LoginLogRepository.Create(tctx, ll); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.LoginLogRepository.DeleteById(tctx, ll.ID) })
	var counter dto.Counter
	env := orgCall(t, OverviewApi{}.OverviewCounterEndPoint, adminA, org, http.MethodGet, "/", "")
	_ = json.Unmarshal(env.Data, &counter)
	if env.Code != 1 || counter.FailLoginCount != 0 {
		t.Fatalf("org user sees failed logins: %+v", env)
	}
	env = orgCall(t, OverviewApi{}.OverviewDateCounterEndPoint, adminA, org, http.MethodGet, "/", "")
	var days []dto.DateCounter
	_ = json.Unmarshal(env.Data, &days)
	for _, d := range days {
		if (d.Type == "登录次数" || d.Type == "活跃用户") && d.Value != 0 {
			t.Fatalf("org user sees login stats: %+v", d)
		}
	}
	admin := &model.User{ID: service.SuperAdminID}
	env = orgCall(t, OverviewApi{}.OverviewCounterEndPoint, admin, org, http.MethodGet, "/", "")
	_ = json.Unmarshal(env.Data, &counter)
	if counter.FailLoginCount == 0 {
		t.Fatalf("system admin does not see failed logins: %+v", env)
	}
}
