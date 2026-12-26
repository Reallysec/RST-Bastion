// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package session

import (
	"strings"
	"testing"
)

func TestParticipants(t *testing.T) {
	s := &Session{ID: "s"}
	notified := []bool{}
	kicked := 0
	p := NewParticipant("p1", "share1", "u1", "127.0.0.1", nil, true, func(string) { kicked++ }, func(on bool) { notified = append(notified, on) })
	s.AddParticipant(p)
	s.AddParticipant(NewParticipant("p2", "share2", "u2", "127.0.0.1", nil, false, nil, nil))
	if s.CountParticipants("share1") != 1 || len(s.Participants()) != 2 {
		t.Fatal("participant registry")
	}
	p.SetControl(true) // 没有变化不通知
	p.SetControl(false)
	p.SetControl(true)
	if len(notified) != 2 || notified[0] || !notified[1] {
		t.Fatalf("notifications %v", notified)
	}
	if !p.NoteInput() || p.NoteInput() {
		t.Fatal("first input should be noted once")
	}
	p.SetControl(false)
	p.SetControl(true)
	if !p.NoteInput() {
		t.Fatal("input after regaining control should be noted again")
	}
	p.Kick("x")
	p.Kick("y")
	if kicked != 1 {
		t.Fatalf("kicked %d times", kicked)
	}
	s.DelParticipant("p1")
	if s.GetParticipant("p1") != nil {
		t.Fatal("participant not removed")
	}
}

func TestWriteInput(t *testing.T) {
	s := &Session{}
	u := &Participant{UserId: "u"}
	if err := s.WriteInput(u, []byte("ls")); err != ErrInputUnsupported {
		t.Fatalf("got %v", err)
	}
	var got string
	s.SetInput(func(from *Participant, p []byte) error { got = from.UserId + ":" + string(p); return nil })
	_ = s.WriteInput(u, []byte("ls"))
	if got != "u:ls" {
		t.Fatalf("got %q", got)
	}
}

// 加入者等待中的复核在失去操作权、被移出、离开时取消
func TestParticipantCancelReview(t *testing.T) {
	s := &Session{}
	for _, end := range []string{"control-off", "kick", "leave"} {
		p := NewParticipant("p-"+end, "share", "u", "", nil, true, nil, nil)
		s.AddParticipant(p)
		canceled := 0
		p.SetReviewCancel(func() { canceled++ })
		switch end {
		case "control-off":
			p.SetControl(false)
		case "kick":
			p.Kick("x")
		case "leave":
			s.DelParticipant(p.ID)
		}
		if canceled != 1 {
			t.Fatalf("%s: canceled %d times", end, canceled)
		}
		p.SetReviewCancel(nil)
		p.CancelReview()
	}
	// 交还操作权不取消
	p := NewParticipant("p-on", "share", "u", "", nil, false, nil, nil)
	p.SetReviewCancel(func() { t.Fatal("canceled on control-on") })
	p.SetControl(true)
	// 过滤器可以是 nil
	if p.Guard() != nil {
		t.Fatal("guard set")
	}
	p.SetGuard(nil)
	if p.Guard() != nil {
		t.Fatal("nil guard not nil")
	}
}

func TestTail(t *testing.T) {
	s := &Session{}
	// 没有共享时不保留
	s.Output("before share\r\n", nil)
	if s.Tail() != "" {
		t.Fatalf("tail kept without a share: %q", s.Tail())
	}
	s.SetTailEnabled(true)
	s.Output("hello\r\n", nil)
	if s.Tail() != "hello\r\n" {
		t.Fatal(s.Tail())
	}
	s.Output(strings.Repeat("x", maxTail)+"\nlast", nil)
	tail := s.Tail()
	if len(tail) > maxTail || !strings.HasSuffix(tail, "last") || strings.Contains(tail, "hello") {
		t.Fatalf("tail len %d", len(tail))
	}
	s.SetTailEnabled(false)
	if s.Tail() != "" {
		t.Fatal("tail should be cleared when sharing ends")
	}
}
