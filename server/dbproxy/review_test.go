// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"next-terminal/server/model"
	"next-terminal/server/service"

	"gorm.io/gorm"
)

func TestReviewStatement(t *testing.T) {
	ok := []struct{ protocol, in, want string }{
		{"mysql", "DELETE /* who */ FROM  t\n WHERE id = 1 -- tail\n", "DELETE FROM t WHERE id = 1"},
		{"mysql", "UPDATE t SET v = 'a  b' # c\n", "UPDATE t SET v = 'a  b'"},
		{"mysql", "SELECT x'41', _utf8mb4'x'", "SELECT x'41', _utf8mb4'x'"},
		{"mysql", "SELECT 1/*!50000 +1*/", "SELECT 1 +1"},
		{"mysql", "DELETE FROM `my  table`", "DELETE FROM `my  table`"},
		{"postgresql", "DELETE FROM t WHERE v = E'a\\nb' -- c\r", "DELETE FROM t WHERE v = E'a\\nb'"},
		{"postgresql", "SELECT $$a  -- b$$", "SELECT $$a  -- b$$"},
		{"redis", `DEL "a  b"`, `DEL "a  b"`},
	}
	for _, c := range ok {
		got, err := reviewStatement(c.protocol, c.in)
		if err != nil || got != c.want {
			t.Errorf("%s %q: got %q, %v; want %q", c.protocol, c.in, got, err, c.want)
		}
	}
	bad := []struct {
		protocol, in string
		err          error
	}{
		// 反斜杠的含义取决于 NO_BACKSLASH_ESCAPES / standard_conforming_strings：各种设置下结果不同
		{"mysql", `DELETE FROM t WHERE v = 'a\' -- '`, errReviewAmbiguous},
		{"postgresql", `DELETE FROM t WHERE v = 'a\' -- '`, errReviewAmbiguous},
		{"mysql", "DELETE FROM t WHERE v = '\x1b[2K'", errReviewControl},
		{"mysql", "DELETE FROM t WHERE v = '‮'", errReviewControl},
		{"mysql", "DELETE FROM t WHERE v = '" + strings.Repeat("x", reviewMaxRunes) + "'", errReviewTooLong},
		{"mysql", "/* only */", errReviewEmpty},
	}
	for _, c := range bad {
		if _, err := reviewStatement(c.protocol, c.in); !errors.Is(err, c.err) {
			t.Errorf("%s %q: err %v, want %v", c.protocol, c.in, err, c.err)
		}
	}
}

// stubReview 替换工单审批的入口，返回调用记录
type reviewCall struct {
	stmt    string
	started bool
}

// reviewMarks stubReview 记下的「已通过，未执行」工单标记
var reviewMarks []string

func stubReview(t *testing.T, available bool, status string) (*[]reviewCall, chan string) {
	t.Helper()
	calls := &[]reviewCall{}
	alerts := make(chan string, 4)
	oldA, oldR, oldC, oldH := reviewAvailable, reviewCommand, commandAlert, ActionHook
	oldS, oldM := stillAuthorised, markNotExecuted
	stillAuthorised = func(string) bool { return true }
	markNotExecuted = func(id, reason string) { reviewMarks = append(reviewMarks, id+": "+reason) }
	reviewMarks = nil
	ActionHook = ticketAction
	reviewAvailable = func() bool { return available }
	reviewCommand = func(ctx context.Context, sessionId, userId, assetId, stmt string, started func(string)) string {
		c := reviewCall{stmt: stmt}
		if started != nil {
			started("ticket-1")
			c.started = true
		}
		*calls = append(*calls, c)
		switch status {
		case "wait":
			<-ctx.Done()
			return ""
		case "late": // 等待被取消的同时审批通过
			<-ctx.Done()
			return model.TicketApproved
		}
		return status
	}
	commandAlert = func(sessionId, userId, assetId, stmt string) { alerts <- stmt }
	t.Cleanup(func() {
		reviewAvailable, reviewCommand, commandAlert, ActionHook = oldA, oldR, oldC, oldH
		stillAuthorised, markNotExecuted = oldS, oldM
	})
	return calls, alerts
}

func reviewGuard(t *testing.T) *Guard {
	t.Helper()
	g, err := NewGuard(rules(
		model.CommandFilterRule{Type: model.CommandRuleTypeCommand, Command: "delete from", Action: model.CommandRuleReview},
		model.CommandFilterRule{Type: model.CommandRuleTypeCommand, Command: "update", Action: model.CommandRuleAlert},
		model.CommandFilterRule{Type: model.CommandRuleTypeRegexp, Command: `secret_table`, Action: model.CommandRuleReject},
	))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func testLive(g *Guard) *Live {
	l := &Live{Session: model.Session{ID: "s1", OrgId: "default", Creator: "u1", AssetId: "a1", Protocol: "mysql"}, guard: g}
	l.ctx, l.cancel = context.WithCancel(tctx)
	return l
}

func TestReviewApproved(t *testing.T) {
	calls, _ := stubReview(t, true, model.TicketApproved)
	l := testLive(reviewGuard(t))
	var waited []string
	v := l.Check(tctx, "DELETE /* note */ FROM t\nWHERE id = 1", func(id, stmt string) { waited = append(waited, id+":"+stmt) })
	if v.Blocked || v.Review != model.TicketApproved || v.Action != model.CommandRuleReview {
		t.Fatalf("verdict %+v", v)
	}
	// 审批人看到的、执行的、浏览器显示的是同一段文本
	want := "DELETE FROM t WHERE id = 1"
	if v.Statement != want || len(*calls) != 1 || (*calls)[0].stmt != want || len(waited) != 1 || waited[0] != "ticket-1:"+want {
		t.Fatalf("statement %q, calls %+v, waited %v", v.Statement, *calls, waited)
	}
}

func TestReviewRejectedTimeoutNoApprover(t *testing.T) {
	for _, st := range []string{model.TicketRejected, model.TicketTimeout, service.ReviewNoApprover, ""} {
		stubReview(t, true, st)
		l := testLive(reviewGuard(t))
		v := l.Check(tctx, "DELETE FROM t", nil)
		if !v.Blocked || v.Message == "" || v.Message == BlockedMessage {
			t.Errorf("%q: verdict %+v", st, v)
		}
		if want := service.ReviewRecordStatus(st); v.Review != want {
			t.Errorf("%q: review %q, want %q", st, v.Review, want)
		}
	}
}

func TestReviewCanceled(t *testing.T) {
	stubReview(t, true, "wait")
	l := testLive(reviewGuard(t))
	ctx, cancel := context.WithCancel(tctx)
	done := make(chan Verdict, 1)
	go func() { done <- l.Check(ctx, "DELETE FROM t", nil) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case v := <-done:
		if !v.Blocked || v.Review != model.TicketCanceled {
			t.Fatalf("verdict %+v", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel did not stop waiting")
	}
}

func TestReviewRefusedBeforeTicket(t *testing.T) {
	calls, _ := stubReview(t, true, model.TicketApproved)
	l := testLive(reviewGuard(t))
	// 写法依赖服务端设置：不创建工单，直接拦截
	if v := l.Check(tctx, `DELETE FROM t WHERE v = 'a\' -- '`, nil); !v.Blocked {
		t.Errorf("ambiguous statement must be blocked: %+v", v)
	}
	if len(*calls) != 0 {
		t.Errorf("no ticket expected, got %+v", *calls)
	}
}

func TestAlert(t *testing.T) {
	_, alerts := stubReview(t, true, "")
	l := testLive(reviewGuard(t))
	v := l.Check(tctx, "UPDATE t SET v = 1", nil)
	if v.Blocked || v.Action != model.CommandRuleAlert {
		t.Fatalf("verdict %+v", v)
	}
	select {
	case s := <-alerts:
		if s != "UPDATE t SET v = 1" {
			t.Errorf("alert text %q", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("alert not sent")
	}
}

func TestReviewLicenseLapsed(t *testing.T) {
	calls, alerts := stubReview(t, false, model.TicketApproved)
	l := testLive(reviewGuard(t))
	// 未开通「命令复核」：复核按拒绝处理，告警照常放行并通知
	if v := l.Check(tctx, "DELETE FROM t", nil); !v.Blocked || len(*calls) != 0 {
		t.Errorf("review without license must be denied: %+v %+v", v, *calls)
	}
	if v := l.Check(tctx, "UPDATE t SET v = 1", nil); v.Blocked {
		t.Errorf("alert without license allows: %+v", v)
	}
	select {
	case <-alerts:
	case <-time.After(2 * time.Second):
		t.Error("alert must not depend on the command review license")
	}
}

func TestDownloadAllowedByAccount(t *testing.T) {
	yes, no := true, false
	strategies := map[string]model.Strategy{"allow": {Download: &yes}, "deny": {Download: &no}}
	find := func(id string) (model.Strategy, error) {
		s, ok := strategies[id]
		if !ok {
			return model.Strategy{}, gorm.ErrRecordNotFound
		}
		return s, nil
	}
	// 长期授权限定账号 app、策略不允许下载；工单授权限定 root、策略允许下载
	candidates := []model.Authorised{
		{ID: "long", StrategyId: "deny", Accounts: "app"},
		{ID: "ticket", StrategyId: "allow", Accounts: "root"},
	}
	if ok, err := downloadAllowed(candidates, "root", find); err != nil || !ok {
		t.Errorf("root uses the ticket grant: %v %v", ok, err)
	}
	if ok, err := downloadAllowed(candidates, "app", find); err != nil || ok {
		t.Errorf("app uses the long-term grant: %v %v", ok, err)
	}
	if _, err := downloadAllowed(candidates, "other", find); err == nil {
		t.Error("account not covered by any grant")
	}
	if ok, _ := downloadAllowed([]model.Authorised{{ID: "x", StrategyId: "deleted"}}, "app", find); ok {
		t.Error("deleted strategy denies")
	}
	if ok, _ := downloadAllowed([]model.Authorised{{ID: "x"}}, "app", find); !ok {
		t.Error("no strategy allows")
	}
}

func TestWatchClient(t *testing.T) {
	// 客户端断开：取消等待
	a, b := net.Pipe()
	canceled := make(chan struct{})
	stop := watchClient(a, bufio.NewReader(a), func() { close(canceled) })
	_ = b.Close()
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("client close not detected")
	}
	stop()

	// 结束监视后连接照常可读，等待期间到达的数据不丢
	a, b = net.Pipe()
	defer a.Close()
	defer b.Close()
	r := bufio.NewReader(a)
	stop = watchClient(a, r, func() { t.Error("must not cancel") })
	time.Sleep(20 * time.Millisecond)
	stop()
	go func() { _, _ = b.Write([]byte("next")) }()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(r, buf); err != nil || string(buf) != "next" {
		t.Fatalf("read after stop: %q %v", buf, err)
	}
}
