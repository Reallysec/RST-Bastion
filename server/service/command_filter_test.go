// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"

	"next-terminal/server/common/term"
	"next-terminal/server/model"
)

func testGuard() *CommandGuard {
	return NewCommandGuard([]model.CommandFilterRule{
		{Type: model.CommandRuleTypeCommand, Command: "rm  -rf", Action: model.CommandRuleReject, Priority: 10, Enabled: true},
		{Type: model.CommandRuleTypeCommand, Command: "reboot", Action: model.CommandRuleReject, Priority: 10, Enabled: true},
		{Type: model.CommandRuleTypeCommand, Command: "shutdown", Action: model.CommandRuleAllow, Priority: 1, Enabled: true},
		{Type: model.CommandRuleTypeCommand, Command: "shutdown", Action: model.CommandRuleReject, Priority: 5, Enabled: true},
		{Type: model.CommandRuleTypeRegexp, Command: `^mkfs(\.|\s)`, Action: model.CommandRuleReject, Priority: 20, Enabled: true},
		{Type: model.CommandRuleTypeCommand, Command: "halt", Action: model.CommandRuleReject, Priority: 1, Enabled: false},
	})
}

func TestCommandGuardCheck(t *testing.T) {
	g := testGuard()
	cases := map[string]bool{
		"rm -rf /":                 true,
		"rm   -rf  /tmp/x":         true,
		"sudo rm -rf /":            true,
		"ls; rm -rf /":             true,
		"cat a | reboot":           true,
		"true && reboot":           true,
		"reboot":                   true,
		"rebooted":                 false,
		"rm -r /tmp":               false,
		"echo rm -rf":              false,
		"shutdown -h now":          false, // 优先级 1 的放行规则先命中
		"mkfs.ext4 /dev/sdb":       true,
		"halt":                     false, // 规则已停用
		"ls -la":                   false,
		"":                         false,
		"sudo nohup reboot":        true,
		"env FOO=1 ls":             false,
		"   reboot   ":             true,
		"(reboot)":                 true,
		"echo $(reboot)":           true,
		"echo `reboot`":            true,
		"tail -f /var/log/syslog":  false,
		"rm -rf":                   true,
		"echo hi & reboot":         true,
		"ls || rm -rf /var/lib/db": true,
		"/sbin/reboot":             true,
		`\reboot`:                  true,
		"'reboot'":                 true,
		"FOO=1 BAR=2 reboot":       true,
		"sudo -u root reboot":      true,
		"sudo -i reboot":           true,
		"timeout 5 reboot":         true,
		"nice -n 10 reboot":        true,
		"rm -fr /":                 true,
		"rm -r -f /":               true,
		"/bin/rm -rf /":            true,
		"sudo -a -b -c -d -e -f -g -h -i -j -k -l reboot": true,
	}
	for cmd, want := range cases {
		if got, _ := g.Check(cmd); got != want {
			t.Errorf("Check(%q) = %v, want %v", cmd, got, want)
		}
	}
	var nilGuard *CommandGuard
	if got, _ := nilGuard.Check("reboot"); got {
		t.Error("nil guard must allow")
	}
}

func TestCommandGuardInspect(t *testing.T) {
	g := testGuard()
	rec := term.NewCommandRecorder(80, nil)
	rec.Output([]byte("user@host:~$ "))

	// 逐键输入，回显及时
	for _, ch := range "reboo" {
		if got := g.Inspect(rec, []byte(string(ch))); got != "" {
			t.Fatalf("blocked too early: %q", got)
		}
		rec.Input([]byte(string(ch)))
		rec.Output([]byte(string(ch)))
	}
	rec.Input([]byte("t"))
	rec.Output([]byte("t"))
	if got := g.Inspect(rec, []byte("\r")); got != "reboot" {
		t.Fatalf("Inspect enter = %q, want reboot", got)
	}

	// 回显落后：键入缓冲仍能识别
	g2 := testGuard()
	rec2 := term.NewCommandRecorder(80, nil)
	rec2.Output([]byte("$ "))
	for _, ch := range "rm -rf /" {
		g2.Inspect(rec2, []byte(string(ch)))
		rec2.Input([]byte(string(ch)))
	}
	if got := g2.Inspect(rec2, []byte("\r")); got == "" {
		t.Fatal("typed-ahead command not blocked")
	}

	// 一次粘贴多行：第二行被拒绝
	g3 := testGuard()
	rec3 := term.NewCommandRecorder(80, nil)
	rec3.Output([]byte("$ "))
	if got := g3.Inspect(rec3, []byte("ls -la\rreboot\r")); got != "reboot" {
		t.Fatalf("paste = %q, want reboot", got)
	}
	// 最后一行没有回车，还不执行
	if got := g3.Inspect(rec3, []byte("ls\rreboot")); got != "" {
		t.Fatalf("unterminated line blocked: %q", got)
	}

	// 退格修改后不再是被禁命令
	g4 := testGuard()
	rec4 := term.NewCommandRecorder(80, nil)
	rec4.Output([]byte("$ "))
	if got := g4.Inspect(rec4, []byte("reboot\x7f\x7f\x7f\x7f\x7f\x7fls\r")); got != "" {
		t.Fatalf("edited line blocked: %q", got)
	}

	// 全屏模式（可由 printf 伪造）中仍检查键入内容，vim 的 :!reboot 也拦截
	g5 := testGuard()
	rec5 := term.NewCommandRecorder(80, nil)
	rec5.Output([]byte("\x1b[?1049h"))
	if got := g5.Inspect(rec5, []byte("reboot\r")); got == "" {
		t.Fatal("typed command in fake alt screen not blocked")
	}
	if got := g5.Inspect(rec5, []byte(":!reboot\r")); got == "" {
		t.Fatal("vim shell escape not blocked")
	}
	if got := g5.Inspect(rec5, []byte("ihello\x1b:wq\r")); got != "" {
		t.Fatalf("normal vim input blocked: %q", got)
	}

	// Ctrl+O 执行当前行
	g6 := testGuard()
	rec6 := term.NewCommandRecorder(80, nil)
	rec6.Output([]byte("$ "))
	if got := g6.Inspect(rec6, []byte("reboot\x0f")); got == "" {
		t.Fatal("Ctrl+O not treated as enter")
	}

	// 关闭回显时用方向键调出历史命令：内容无法确认，拒绝
	g7 := testGuard()
	rec7 := term.NewCommandRecorder(80, nil)
	rec7.Output([]byte("$ "))
	if got := g7.Inspect(rec7, []byte("\x1b[A\r")); got == "" {
		t.Fatal("echo-off history recall not blocked")
	}
	// 回显正常时调出的命令按回显检查
	g8 := testGuard()
	rec8 := term.NewCommandRecorder(80, nil)
	rec8.Output([]byte("$ "))
	rec8.Input([]byte("\x1b[A"))
	rec8.Output([]byte("ls -la"))
	if got := g8.Inspect(rec8, []byte("\x1b[A\r")); got != "" {
		t.Fatalf("recalled allowed command blocked: %q", got)
	}

	// ESC [ 后紧跟回车：回车不能被当作序列吞掉
	g9 := testGuard()
	rec9 := term.NewCommandRecorder(80, nil)
	rec9.Output([]byte("$ "))
	if got := g9.Inspect(rec9, []byte("reboot\x1b[\r")); got == "" {
		t.Fatal("ESC [ swallowed Enter")
	}
}

func TestValidateRule(t *testing.T) {
	s := commandFilterService{}
	bad := []model.CommandFilterRule{
		{Type: "x", Command: "ls", Action: model.CommandRuleReject},
		{Type: model.CommandRuleTypeRegexp, Command: "([", Action: model.CommandRuleReject},
		{Type: model.CommandRuleTypeCommand, Command: "  ", Action: model.CommandRuleReject},
		{Type: model.CommandRuleTypeCommand, Command: "ls", Action: "drop"},
	}
	for _, r := range bad {
		if err := s.ValidateRule(&r); err == nil {
			t.Errorf("ValidateRule(%+v) = nil, want error", r)
		}
	}
	ok := model.CommandFilterRule{Type: model.CommandRuleTypeCommand, Command: "  rm   -rf ", Action: model.CommandRuleReject}
	if err := s.ValidateRule(&ok); err != nil || ok.Command != "rm -rf" {
		t.Errorf("ValidateRule normalised = %q, %v", ok.Command, err)
	}
}

// 键入很快时，回车到达时最后几个字符的回显还在路上：记录的必须是完整命令，不是回显到一半的内容
func TestCommandGuardRejectRecordsWholeCommand(t *testing.T) {
	g := testGuard()
	rec := term.NewCommandRecorder(80, nil)
	rec.Output([]byte("$ "))
	for _, ch := range "rm -rf /data" {
		g.Inspect(rec, []byte(string(ch)))
		rec.Input([]byte(string(ch)))
	}
	rec.Output([]byte("rm -rf /d"))
	if got := g.Inspect(rec, []byte("\r")); got != "rm -rf /data" {
		t.Fatalf("recorded %q, want the whole command", got)
	}

	// 编辑过的行以回显为准：键入的字符不反映光标移动
	g2 := testGuard()
	rec2 := term.NewCommandRecorder(80, nil)
	rec2.Output([]byte("$ "))
	g2.Inspect(rec2, []byte("rm -rf /data"))
	g2.Inspect(rec2, []byte("\x17")) // Ctrl+W 删掉最后一个词
	rec2.Input([]byte("rm -rf /data\x17"))
	rec2.Output([]byte("rm -rf"))
	if got := g2.Inspect(rec2, []byte("\r")); got != "rm -rf" {
		t.Fatalf("edited line recorded %q, want the echoed line", got)
	}
}
