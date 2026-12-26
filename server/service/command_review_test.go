// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"strings"
	"testing"

	"next-terminal/server/common/term"
	"next-terminal/server/model"
	"next-terminal/server/repository"
)

// 没有登记复核实现（社区版）：即使授权检查通过，复核规则也按拒绝处理；告警照常放行，并通知超级管理员
func TestCommandReviewWithoutReviewer(t *testing.T) {
	withTicketLicense(t, true)
	commandReviewer = nil
	if CommandReviewAvailable() {
		t.Fatal("review available without a reviewer")
	}
	g := reviewGuard(CommandReviewAvailable())
	rec := term.NewCommandRecorder(80, nil)
	if v := g.Evaluate(rec, []byte("systemctl restart nginx\r")); v.Action != model.CommandRuleReject {
		t.Fatalf("review verdict = %+v", v)
	}
	if v := g.Evaluate(rec, []byte("cat a\r")); v.Action != "" || len(v.Alerts) != 1 {
		t.Fatalf("alert verdict = %+v", v)
	}
	st := ReviewCommand(tctx, "sess-ce", "u", "a", "systemctl restart nginx", "", func(string) { t.Error("ticket created") })
	if st == model.TicketApproved || ReviewRecordStatus(st) != model.TicketRejected {
		t.Fatalf("review result = %q", st)
	}
	WithdrawCommandReview("x")
	MarkReviewNotExecuted("x", "y")

	user, asset := testUser(t, "alert-user"), testAsset(t, "alert-asset")
	unread := func() int64 {
		n, err := repository.NotificationRepository.CountUnread(tctx, SuperAdminID)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := unread()
	t.Cleanup(func() {
		tdb().Where("user_id = ? and event = ?", SuperAdminID, EventCommandAlert).Delete(&model.Notification{})
	})
	CommandAlert("sess-ce", user.ID, asset.ID, "cat a")
	if n := unread(); n != before+1 {
		t.Fatalf("super admin unread %d -> %d", before, n)
	}
	// 超级管理员自己执行的不通知自己
	CommandAlert("sess-ce", SuperAdminID, asset.ID, "cat a")
	if n := unread(); n != before+1 {
		t.Fatalf("self alert sent: %d", n)
	}
}

func reviewGuard(enabled bool) *CommandGuard {
	g := NewCommandGuard([]model.CommandFilterRule{
		{Type: model.CommandRuleTypeCommand, Command: "reboot", Action: model.CommandRuleReject, Priority: 1, Enabled: true},
		{Type: model.CommandRuleTypeCommand, Command: "systemctl restart", Action: model.CommandRuleReview, Priority: 2, Enabled: true},
		{Type: model.CommandRuleTypeCommand, Command: "cat", Action: model.CommandRuleAlert, Priority: 3, Enabled: true},
	})
	g.reviewEnabled = enabled
	return g
}

func TestCommandGuardReviewAndAlert(t *testing.T) {
	g := reviewGuard(true)
	rec := term.NewCommandRecorder(80, nil)
	v := g.Evaluate(rec, []byte("systemctl restart nginx\r"))
	if v.Action != model.CommandRuleReview || v.Command != "systemctl restart nginx" || v.Hold != len("systemctl restart nginx") {
		t.Fatalf("review verdict = %+v", v)
	}
	// 告警照常执行，同一次输入里后面的复核命令仍然拦下
	v = g.Evaluate(rec, []byte("cat /etc/passwd\rsystemctl restart sshd\rls\r"))
	if v.Action != model.CommandRuleReview || len(v.Alerts) != 1 || v.Alerts[0] != "cat /etc/passwd" || v.Hold != len("cat /etc/passwd\rsystemctl restart sshd") {
		t.Fatalf("alert+review verdict = %+v", v)
	}
	v = g.Evaluate(rec, []byte("cat a\r"))
	if v.Action != "" || len(v.Alerts) != 1 {
		t.Fatalf("alert verdict = %+v", v)
	}
	if g.Inspect(rec, []byte("systemctl restart x\r")) != "" {
		t.Fatal("Inspect must only report rejected commands")
	}
	if v := g.Evaluate(rec, []byte("reboot\r")); v.Action != model.CommandRuleReject {
		t.Fatalf("reject verdict = %+v", v)
	}

	// 复核不可用：复核按拒绝，告警不受影响
	g = reviewGuard(false)
	if v := g.Evaluate(rec, []byte("systemctl restart nginx\r")); v.Action != model.CommandRuleReject {
		t.Fatalf("unlicensed review = %+v", v)
	}
	if v := g.Evaluate(rec, []byte("cat a\r")); v.Action != "" || len(v.Alerts) != 1 {
		t.Fatalf("unlicensed alert = %+v", v)
	}
}

// 键入内容与回显不同：审批人必须看到将要执行的命令（回显），键入内容只作参考
func TestCommandReviewUsesEchoedLine(t *testing.T) {
	g := NewCommandGuard([]model.CommandFilterRule{
		{Type: model.CommandRuleTypeCommand, Command: "kubectl delete", Action: model.CommandRuleReview, Priority: 1, Enabled: true},
		{Type: model.CommandRuleTypeCommand, Command: "rm -rf /", Action: model.CommandRuleReject, Priority: 2, Enabled: true},
	})
	g.reviewEnabled = true
	rec := term.NewCommandRecorder(200, nil)
	rec.Output([]byte("$ "))
	typed := "kubectl delete ns prod --dry-run=client"
	// 键入整行（远端逐字回显），左移 17 次后按 Ctrl+K 删掉 " --dry-run=client"，远端回显退格与清到行尾
	for _, c := range typed {
		if v := g.Evaluate(rec, []byte(string(c))); v.Action != "" {
			t.Fatalf("verdict while typing = %+v", v)
		}
		rec.Input([]byte(string(c)))
		rec.Output([]byte(string(c)))
	}
	left := strings.Repeat("\x1b[D", len(" --dry-run=client"))
	g.Evaluate(rec, []byte(left))
	rec.Output([]byte(strings.Repeat("\b", len(" --dry-run=client"))))
	g.Evaluate(rec, []byte{0x0b})
	rec.Output([]byte("\x1b[K"))

	v := g.Evaluate(rec, []byte("\r"))
	if v.Action != model.CommandRuleReview || v.Command != "kubectl delete ns prod" || !v.Echoed || v.Typed != typed {
		t.Fatalf("verdict = %+v, want echoed kubectl delete ns prod", v)
	}
	v = g.SettleReview(tctx, rec, v)
	if v.Action != model.CommandRuleReview || v.Command != "kubectl delete ns prod" || v.Typed != typed {
		t.Fatalf("settled = %+v", v)
	}
	if !ReviewedLineUnchanged(rec, v) {
		t.Fatal("line reported changed")
	}
	// 审批期间当前行被改动（缓冲输入、远端补全）：不执行
	rec.Output([]byte(" --all"))
	if ReviewedLineUnchanged(rec, v) {
		t.Fatal("changed line not detected")
	}

	// 回显稳定后命中拒绝规则：改为拒绝
	rec2 := term.NewCommandRecorder(200, nil)
	rec2.Output([]byte("$ kubectl delete ns prod; rm -rf /"))
	v = g.SettleReview(tctx, rec2, Verdict{Action: model.CommandRuleReview, Command: "kubectl delete ns prod", Echoed: true})
	if v.Action != model.CommandRuleReject {
		t.Fatalf("settled with reject rule = %+v", v)
	}

	// 全屏程序中回显不可信：键入未经编辑时按键入内容复核，编辑过则拒绝
	alt := term.NewCommandRecorder(200, nil)
	alt.Output([]byte("\x1b[?1049h"))
	if v := g.Evaluate(alt, []byte("kubectl delete ns dev\r")); v.Action != model.CommandRuleReview || v.Echoed || v.Command != "kubectl delete ns dev" {
		t.Fatalf("untrusted unedited = %+v", v)
	}
	if v := g.Evaluate(alt, []byte(typed+left+"\x0b\r")); v.Action != model.CommandRuleReject {
		t.Fatalf("untrusted edited = %+v, want reject", v)
	}
}

// 回车到达时回显还没跟上：告警记下完整的键入内容，与之后识别出的命令记录一致
func TestAlertUsesTypedWhenEchoLags(t *testing.T) {
	g := reviewGuard(true)
	rec := term.NewCommandRecorder(80, nil)
	rec.Output([]byte("host:~$ "))
	for _, ch := range "cat /etc/passwd" {
		g.Evaluate(rec, []byte(string(ch)))
		rec.Input([]byte(string(ch)))
	}
	rec.Output([]byte("cat /etc/pas")) // 最后几个字符的回显还没到
	v := g.Evaluate(rec, []byte("\r"))
	if len(v.Alerts) != 1 || v.Alerts[0] != "cat /etc/passwd" {
		t.Fatalf("alerts = %q", v.Alerts)
	}
	// 回显与键入不同（如补全或编辑）时以回显为准
	rec2 := term.NewCommandRecorder(80, nil)
	rec2.Output([]byte("host:~$ "))
	for _, ch := range "cat /etc/pa\t" {
		g.Evaluate(rec2, []byte(string(ch)))
		rec2.Input([]byte(string(ch)))
	}
	rec2.Output([]byte("cat /etc/passwd"))
	if v := g.Evaluate(rec2, []byte("\r")); len(v.Alerts) != 1 || v.Alerts[0] != "cat /etc/passwd" {
		t.Fatalf("completed alerts = %q", v.Alerts)
	}
}
