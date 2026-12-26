// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/term"
	"next-terminal/server/global/session"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"

	"github.com/gorilla/websocket"
)

func shareTestUser(t *testing.T, ctx context.Context, typ string) model.User {
	t.Helper()
	u := model.User{ID: utils.UUID(), Username: "share-" + utils.UUID()[:8], Type: typ, Status: nt.StatusEnabled, Created: common.NowJsonTime()}
	if err := repository.UserRepository.Create(ctx, &u); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.UserRepository.DeleteById(ctx, u.ID) })
	return u
}

// liveTestSession 登记一个在线会话（数据库为已连接、会话管理器中存在）
func liveTestSession(t *testing.T, ctx context.Context, creator, assetId string) *session.Session {
	t.Helper()
	s := model.Session{ID: utils.UUID(), Creator: creator, AssetId: assetId, Status: nt.Connected, Mode: nt.Native, Protocol: nt.SSH}
	if err := repository.SessionRepository.Create(ctx, &s); err != nil {
		t.Fatal(err)
	}
	live := &session.Session{ID: s.ID, Mode: nt.Native, Observer: session.NewObserver(s.ID)}
	session.GlobalSessionManager.Add(live)
	t.Cleanup(func() {
		session.GlobalSessionManager.Del(s.ID)
		_ = repository.SessionRepository.DeleteById(ctx, s.ID)
		_ = repository.SessionShareRepository.DeleteBySessionId(ctx, s.ID)
	})
	return live
}

// H2：观察者不读数据时，关闭会话（持有全局锁的路径）不能被卡住
func TestCloseSessionWithStalledObserver(t *testing.T) {
	ctx := tctx
	owner := shareTestUser(t, ctx, nt.TypeUser)
	live := liveTestSession(t, ctx, owner.ID, "asset-z")
	conns := make(chan *websocket.Conn, 1)
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err == nil {
			conns <- c
		}
	}))
	defer srv.Close()
	client, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }() // 从不读取
	ob := &session.Session{ID: utils.UUID(), Mode: nt.Native, WebSocket: <-conns}
	live.AttachObserver(ob, nil)
	big := []byte(strings.Repeat("z", 1<<20))
	for i := 0; i < 32; i++ {
		live.Output("", big)
	}
	done := make(chan struct{})
	go func() {
		SessionService.CloseSessionById(live.ID, 0, "test")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("CloseSessionById blocked by a non-reading observer")
	}
	// 其他会话的关闭不受影响（全局锁已释放）
	other := liveTestSession(t, ctx, owner.ID, "asset-z")
	finished := make(chan struct{})
	go func() {
		SessionService.CloseSessionById(other.ID, 0, "test")
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("global session lock held")
	}
}

func guardOf(rules ...model.CommandFilterRule) *CommandGuard {
	for i := range rules {
		rules[i].Type, rules[i].Priority, rules[i].Enabled = model.CommandRuleTypeCommand, i+1, true
	}
	g := NewCommandGuard(rules)
	g.reviewEnabled = true
	return g
}

// M4：会话的过滤器与加入者自己的过滤器都要通过，取最严格的结果：拒绝 > 复核 > 告警 > 放行
func TestEvaluateSharedStrictest(t *testing.T) {
	owner := guardOf(model.CommandFilterRule{Command: "cat", Action: model.CommandRuleAlert},
		model.CommandFilterRule{Command: "systemctl restart", Action: model.CommandRuleReview})
	joiner := guardOf(model.CommandFilterRule{Command: "cat", Action: model.CommandRuleReject},
		model.CommandFilterRule{Command: "ls", Action: model.CommandRuleAlert},
		model.CommandFilterRule{Command: "uptime", Action: model.CommandRuleReview})
	rec := term.NewCommandRecorder(80, nil)
	checks := []*CommandGuard{owner, joiner}

	// 所有者告警、加入者拒绝：拒绝
	if v := EvaluateShared(rec, []byte("cat /etc/shadow\r"), checks, nil); v.Action != model.CommandRuleReject || v.Command != "cat /etc/shadow" {
		t.Fatalf("alert+reject = %+v", v)
	}
	// 所有者放行、加入者复核：复核
	if v := EvaluateShared(rec, []byte("uptime\r"), checks, nil); v.Action != model.CommandRuleReview || v.Command != "uptime" {
		t.Fatalf("allow+review = %+v", v)
	}
	// 所有者复核、加入者放行：复核
	if v := EvaluateShared(rec, []byte("systemctl restart x\r"), checks, nil); v.Action != model.CommandRuleReview {
		t.Fatalf("review+allow = %+v", v)
	}
	// 只有加入者告警：告警
	if v := EvaluateShared(rec, []byte("ls /\r"), checks, nil); v.Action != "" || len(v.Alerts) != 1 || v.Alerts[0] != "ls /" {
		t.Fatalf("alert = %+v", v)
	}
	// 都要求复核：取最先出现的回车
	v := EvaluateShared(rec, []byte("uptime\rsystemctl restart y\r"), checks, nil)
	if v.Action != model.CommandRuleReview || v.Hold != len("uptime") {
		t.Fatalf("review+review = %+v", v)
	}
	// 只有会话的过滤器（所有者自己的输入）：不受加入者过滤器影响
	if v := EvaluateShared(rec, []byte("cat a\r"), []*CommandGuard{owner, nil}, []*CommandGuard{joiner}); v.Action != "" || len(v.Alerts) != 1 {
		t.Fatalf("owner input = %+v", v)
	}
	// 都没有过滤器：放行
	if v := EvaluateShared(rec, []byte("cat a\r"), []*CommandGuard{nil, nil}, nil); v.Action != "" || len(v.Alerts) != 0 {
		t.Fatalf("no guard = %+v", v)
	}
	// 复核前回显稳定后：任一过滤器拒绝即拒绝
	rec2 := term.NewCommandRecorder(80, nil)
	settled := SettleShared(tctx, rec2, Verdict{Action: model.CommandRuleReview, Command: "cat /etc/hosts"}, checks)
	if settled.Action != model.CommandRuleReject {
		t.Fatalf("settled = %+v", settled)
	}
}

// grantFor 给用户一条资产授权（可选命令过滤器、账号限制），测试结束删除
func grantFor(t *testing.T, userId, assetId, accounts, filterId string) *model.Authorised {
	t.Helper()
	a := &model.Authorised{ID: utils.Sign([]string{assetId, userId, ""}), AssetId: assetId, UserId: userId, Accounts: accounts, CommandFilterId: filterId, Created: common.NowJsonTime()}
	if err := repository.AuthorisedRepository.Create(tctx, a); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.AuthorisedRepository.DeleteById(tctx, a.ID) })
	return a
}

// M1、M2：复核通过后执行前的检查
func TestApprovedCommandBlocked(t *testing.T) {
	ctx := tctx
	withTicketLicense(t, true)
	joiner := shareTestUser(t, ctx, nt.TypeUser)
	assetId := utils.UUID()
	// 会话没有创建者时视为授权有效（只检查加入者部分）
	s := model.Session{ID: utils.UUID(), AssetId: assetId, Username: "root", Status: nt.Connected, Mode: nt.Native, Protocol: nt.SSH}
	if err := repository.SessionRepository.Create(ctx, &s); err != nil {
		t.Fatal(err)
	}
	live := &session.Session{ID: s.ID, Mode: nt.Native, Observer: session.NewObserver(s.ID)}
	session.GlobalSessionManager.Add(live)
	t.Cleanup(func() {
		session.GlobalSessionManager.Del(s.ID)
		_ = repository.SessionRepository.DeleteById(ctx, s.ID)
	})
	grant := grantFor(t, joiner.ID, assetId, "", "")
	p := session.NewParticipant(utils.UUID(), "share", joiner.ID, "", nil, true, nil, nil)
	live.AddParticipant(p)

	if r := ApprovedCommandBlocked(ctx, s.ID, nil); r != "" {
		t.Fatalf("owner blocked: %s", r)
	}
	if r := ApprovedCommandBlocked(ctx, s.ID, p); r != "" {
		t.Fatalf("joiner blocked: %s", r)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if r := ApprovedCommandBlocked(canceled, s.ID, nil); r == "" {
		t.Fatal("canceled wait not blocked")
	}
	// 「命令复核」授权失效
	restore := SetFeatureCheckForTest(func(string) error { return errors.New("unlicensed") })
	if r := ApprovedCommandBlocked(ctx, s.ID, nil); !strings.Contains(r, "命令复核") {
		t.Fatalf("license lapse = %q", r)
	}
	restore()
	// 加入者的授权失效
	_ = repository.AuthorisedRepository.DeleteById(ctx, grant.ID)
	if r := ApprovedCommandBlocked(ctx, s.ID, p); r != "提交命令的加入者的资产授权已失效" {
		t.Fatalf("joiner grant lapse = %q", r)
	}
	grantFor(t, joiner.ID, assetId, "", "")
	// 加入者失去操作权、离开
	p.SetControl(false)
	if r := ApprovedCommandBlocked(ctx, s.ID, p); r != "提交命令的加入者已失去操作权" {
		t.Fatalf("control lost = %q", r)
	}
	p.SetControl(true)
	live.DelParticipant(p.ID)
	if r := ApprovedCommandBlocked(ctx, s.ID, p); r != "提交命令的加入者已失去操作权" {
		t.Fatalf("joiner left = %q", r)
	}
	// 会话所有者的资产授权失效
	owner := shareTestUser(t, ctx, nt.TypeUser)
	if err := repository.SessionRepository.UpdateById(ctx, &model.Session{Creator: owner.ID}, s.ID); err != nil {
		t.Fatal(err)
	}
	if r := ApprovedCommandBlocked(ctx, s.ID, nil); r != "资产授权已失效" {
		t.Fatalf("owner grant lapse = %q", r)
	}
}
