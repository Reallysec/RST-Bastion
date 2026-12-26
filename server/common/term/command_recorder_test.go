// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package term

import (
	"reflect"
	"testing"
)

type step struct {
	in  string
	out string
}

func record(t *testing.T, cols int, steps []step) []string {
	t.Helper()
	var got []string
	r := NewCommandRecorder(cols, func(s string) { got = append(got, s) })
	for _, s := range steps {
		if s.in != "" {
			r.Input([]byte(s.in))
		}
		if s.out != "" {
			r.Output([]byte(s.out))
		}
	}
	return got
}

func TestCommandRecorder(t *testing.T) {
	const ps1 = "\x1b]0;root@web: ~\x07\x1b[01;32mroot@web\x1b[00m:~# "
	cases := []struct {
		name  string
		cols  int
		steps []step
		want  []string
	}{
		{
			name: "typed command",
			steps: []step{
				{out: "Welcome\r\n" + ps1},
				{in: "l", out: "l"}, {in: "s", out: "s"}, {in: " -la", out: " -la"},
				{in: "\r", out: "\r\ntotal 0\r\n" + ps1},
			},
			want: []string{"ls -la"},
		},
		{
			name: "backspace and tab completion",
			steps: []step{
				{out: ps1},
				{in: "cat /etc/hos", out: "cat /etc/hos"},
				{in: "\t", out: "ts "},
				{in: "\x7f", out: "\b\x1b[K"},
				{in: "x", out: "x"}, {in: "\x7f", out: "\b \b"},
				{in: "\r", out: "\r\n127.0.0.1 localhost\r\n" + ps1},
			},
			want: []string{"cat /etc/hosts"},
		},
		{
			name: "history recall replaces line",
			steps: []step{
				{out: ps1},
				{in: "echo hi", out: "echo hi"},
				{in: "\x1b[A", out: "\b\b\b\b\b\b\buptime\x1b[K"},
				{in: "\r", out: "\r\n up 3 days\r\n" + ps1},
			},
			want: []string{"uptime"},
		},
		{
			name: "password prompt is not recorded",
			steps: []step{
				{out: ps1},
				{in: "sudo id", out: "sudo id"},
				{in: "\r", out: "\r\n[sudo] password for root: "},
				{in: "s3cret"},
				{in: "\r", out: "\r\nuid=0(root)\r\n" + ps1},
			},
			want: []string{"sudo id"},
		},
		{
			name: "pasted command with enter before echo",
			steps: []step{
				{out: ps1},
				{in: "whoami\r", out: "whoami\r\nroot\r\n" + ps1},
			},
			want: []string{"whoami"},
		},
		{
			name: "multi-line paste without bracketed mode",
			steps: []step{
				{out: ps1},
				{in: "id\rhostname\r", out: "id\r\nuid=0\r\n" + ps1 + "hostname\r\nweb\r\n" + ps1},
			},
			want: []string{"id", "hostname"},
		},
		{
			name: "ctrl+c discards line",
			steps: []step{
				{out: ps1},
				{in: "rm -rf /tmp/x", out: "rm -rf /tmp/x"},
				{in: "\x03", out: "^C\r\n" + ps1},
				{in: "pwd", out: "pwd"},
				{in: "\r", out: "\r\n/root\r\n" + ps1},
			},
			want: []string{"pwd"},
		},
		{
			name: "vim input is ignored",
			steps: []step{
				{out: ps1},
				{in: "vim a.txt", out: "vim a.txt"},
				{in: "\r", out: "\r\n\x1b[?1049h\x1b[?1h"},
				{in: "ihello\r\x1b:wq\r", out: "hello\r\n"},
				{out: "\x1b[?1049l" + ps1},
				{in: "ls", out: "ls"},
				{in: "\r", out: "\r\na.txt\r\n" + ps1},
			},
			want: []string{"vim a.txt", "ls"},
		},
		{
			name: "long command wraps",
			cols: 20,
			steps: []step{
				{out: "$ "},
				{in: "echo 0123456789abcdefghij", out: "echo 0123456789abc \rdefghij"},
				{in: "\r", out: "\r\n0123456789abcdefghij\r\n$ "},
			},
			want: []string{"echo 0123456789abcdefghij"},
		},
		{
			name: "bracketed paste of two lines",
			steps: []step{
				{out: "$ "},
				{in: "\x1b[200~echo a\necho b\x1b[201~", out: "echo a\r\necho b"},
				{in: "\r", out: "\r\na\r\nb\r\n$ "},
			},
			want: []string{"echo a\necho b"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := record(t, c.cols, c.steps)
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

// 共享会话：命令记在提交它（按下那次回车）的用户名下，而不是回显换行时最近一次按回车的人
func TestCommandRecorderAttribution(t *testing.T) {
	const ps1 = "$ "
	var got []string
	r := NewCommandRecorderBy(80, func(user, cmd string) { got = append(got, user+":"+cmd) })
	r.Output([]byte(ps1))
	r.InputBy("alice", []byte("whoami"))
	r.Output([]byte("whoami"))
	r.InputBy("alice", []byte("\r"))
	r.Output([]byte("\r\nalice\r\n" + ps1))
	// bob 一次粘贴多行：第一行取自回显，后面排队的行都记在 bob 名下，即使之后 alice 按了回车
	r.InputBy("bob", []byte("echo 1\recho 2\recho 3\r"))
	r.Output([]byte("echo 1\r\n1\r\n" + ps1))
	r.InputBy("alice", []byte("pwd\r"))
	r.Output([]byte("pwd\r\n/root\r\n" + ps1))
	want := []string{"alice:whoami", "bob:echo 1", "bob:echo 2", "bob:echo 3", "alice:pwd"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}

	// alice 回车后、回显换行到达之前 bob 也按了回车：alice 的命令仍记在 alice 名下
	got = nil
	r = NewCommandRecorderBy(80, func(user, cmd string) { got = append(got, user+":"+cmd) })
	r.Output([]byte(ps1))
	r.InputBy("alice", []byte("id"))
	r.Output([]byte("id"))
	r.InputBy("alice", []byte("\r"))
	r.InputBy("bob", []byte("\r"))
	r.Output([]byte("\r\nuid=0\r\n" + ps1))
	if len(got) == 0 || got[0] != "alice:id" {
		t.Fatalf("got %q", got)
	}
}
