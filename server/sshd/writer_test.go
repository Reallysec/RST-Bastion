// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package sshd

import (
	"bytes"
	"context"
	"io"
	"sync"
	"testing"
	"time"

	"next-terminal/server/common/nt"
	"next-terminal/server/common/term"
	"next-terminal/server/global/session"
	"next-terminal/server/model"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/gliderlabs/ssh"
)

// 会话结束后 Read 必须返回，否则 ssh 库读输入的协程与管道一直泄漏
func TestWriterReadReturnsWhenSessionEnds(t *testing.T) {
	w := NewWriter("s", nil, nil, nil, nil, "u", "a")
	// 不启动 pump（没有前端连接）：模拟用户这一侧没有输入
	w.pumpOnce.Do(func() { w.front = make(chan frontRead) })
	done := make(chan error, 1)
	go func() {
		_, err := w.Read(make([]byte, 16))
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	w.Close()
	select {
	case err := <-done:
		if err != io.EOF {
			t.Fatalf("got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read blocked after the session ended")
	}
}

// fakeFront 用户这一侧的 SSH 连接：只记录写给用户的内容
type fakeFront struct {
	ssh.Session
	mu  sync.Mutex
	out bytes.Buffer
}

func (f *fakeFront) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.out.Write(p)
}

// 共享会话中加入者的输入与所有者一样经过命令过滤，被拦截的命令记在加入者名下
func TestWriterJoinerCommandAttributed(t *testing.T) {
	ctx := tctx
	sessionId := sessionRow(t)
	t.Cleanup(func() { tdb().Where("session_id = ?", sessionId).Delete(&model.SessionCommand{}) })
	guard := service.NewCommandGuard([]model.CommandFilterRule{
		{Type: model.CommandRuleTypeCommand, Command: "reboot", Action: model.CommandRuleReject, Priority: 1, Enabled: true},
	})
	front := &fakeFront{}
	rec := service.SessionCommandService.NewRecorder(sessionId, "owner", "asset", 80)
	w := NewWriter(sessionId, front, &term.NextTerminal{}, rec, guard, "owner", "asset")
	defer w.Close()
	w.pumpOnce.Do(func() { w.front = make(chan frontRead) })
	go func() {
		_ = w.Inject(session.NewParticipant("p1", "share", "joiner", "", nil, true, nil, nil), []byte("reboot\r"))
	}()
	buf := make([]byte, 64)
	n, err := w.Read(buf)
	if err != nil || n != 1 || buf[0] != 0x03 {
		t.Fatalf("read %q %v, want Ctrl+C", buf[:n], err)
	}
	front.mu.Lock()
	notice := front.out.String()
	front.mu.Unlock()
	if notice == "" {
		t.Fatal("blocked notice not shown")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		var items []model.SessionCommand
		tdb().WithContext(ctx).Where("session_id = ?", sessionId).Find(&items)
		if len(items) == 1 {
			if items[0].UserId != "joiner" || !items[0].Blocked || items[0].Command != "reboot" {
				t.Fatalf("command = %+v", items[0])
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("blocked command not recorded: %d rows", len(items))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// fakeCtx 前端连接的上下文：只用到 context.Context 部分
type fakeCtx struct {
	ssh.Context
	ctx context.Context
}

func (c fakeCtx) Deadline() (time.Time, bool) { return c.ctx.Deadline() }
func (c fakeCtx) Done() <-chan struct{}       { return c.ctx.Done() }
func (c fakeCtx) Err() error                  { return c.ctx.Err() }
func (c fakeCtx) Value(k any) any             { return c.ctx.Value(k) }

type fakeFrontCtx struct {
	*fakeFront
	ctx context.Context
}

func (f fakeFrontCtx) Context() ssh.Context { return fakeCtx{ctx: f.ctx} }

// M4：加入者的输入还要通过他自己授权上的命令过滤器（会话本身没有过滤器）
func TestWriterJoinerOwnFilter(t *testing.T) {
	sessionId := sessionRow(t)
	t.Cleanup(func() { tdb().Where("session_id = ?", sessionId).Delete(&model.SessionCommand{}) })
	rec := service.SessionCommandService.NewRecorder(sessionId, "owner", "asset", 80)
	w := NewWriter(sessionId, &fakeFront{}, &term.NextTerminal{}, rec, nil, "owner", "asset")
	defer w.Close()
	w.pumpOnce.Do(func() { w.front = make(chan frontRead) })
	jp := session.NewParticipant("p1", "share", "joiner", "", nil, true, nil, nil)
	jp.SetGuard(service.NewCommandGuard([]model.CommandFilterRule{
		{Type: model.CommandRuleTypeCommand, Command: "rm", Action: model.CommandRuleReject, Priority: 1, Enabled: true},
	}))
	buf := make([]byte, 64)
	go func() { _ = w.Inject(jp, []byte("rm -rf /data\r")) }()
	if n, err := w.Read(buf); err != nil || n != 1 || buf[0] != 0x03 {
		t.Fatalf("joiner read %q %v, want Ctrl+C", buf[:n], err)
	}
	// 所有者自己的输入不受加入者过滤器影响
	go func() { w.front <- frontRead{data: []byte("rm -rf /tmp/x\r")} }()
	if n, err := w.Read(buf); err != nil || string(buf[:n]) != "rm -rf /tmp/x\r" {
		t.Fatalf("owner read %q %v", buf[:n], err)
	}
}

// sessionRow 建一条默认组织内的会话记录：命令记录按会话所在组织写入
func sessionRow(t *testing.T) string {
	t.Helper()
	s := model.Session{ID: utils.UUID(), OrgId: "default", Status: nt.Connected, Mode: nt.Native, Protocol: nt.SSH}
	if err := tdb().Create(&s).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tdb().Where("id = ?", s.ID).Delete(&model.Session{}) })
	return s.ID
}
