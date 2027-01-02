// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"
	"time"

	"next-terminal/server/common/nt"
	"next-terminal/server/global/session"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

// 会话标为已连接之后、登记到管理器之前被断开：登记时要补上关闭，不能留下还能用的连接
func TestRegisterClosesSessionDisconnectedMeanwhile(t *testing.T) {
	open := func() (*session.Session, chan struct{}) {
		t.Helper()
		id := utils.UUID()
		if err := repository.SessionRepository.Create(tctx, &model.Session{ID: id, Status: nt.NoConnect, Protocol: nt.SSH}); err != nil {
			t.Fatal(err)
		}
		if ok, err := repository.SessionRepository.MarkConnected(tctx, id, &model.Session{}); !ok || err != nil {
			t.Fatal(ok, err)
		}
		closed := make(chan struct{})
		t.Cleanup(func() {
			session.GlobalSessionManager.Take(id)
			_ = repository.SessionRepository.DeleteById(tctx, id)
		})
		return &session.Session{ID: id, Protocol: nt.SSH, Mode: nt.Native, Closer: func() { close(closed) }}, closed
	}
	mustClose := func(s *session.Session, closed chan struct{}) {
		t.Helper()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatal("连接没有被关闭")
		}
		if session.GlobalSessionManager.GetById(s.ID) != nil {
			t.Error("会话仍在管理器里")
		}
	}

	t.Run("已断开", func(t *testing.T) {
		s, closed := open()
		SessionService.CloseSessionById(s.ID, 802, "管理员强制断开")
		SessionService.Register(s)
		mustClose(s, closed)
		got, err := repository.SessionRepository.FindById(tctx, s.ID)
		if err != nil || got.Status != nt.Disconnected || got.Message != "管理员强制断开" {
			t.Errorf("断开原因被改写：%+v %v", got, err)
		}
	})
	t.Run("正在断开，数据库还没写", func(t *testing.T) {
		s, closed := open()
		session.GlobalSessionManager.MarkClosing(s.ID)
		defer session.GlobalSessionManager.DoneClosing(s.ID)
		SessionService.Register(s)
		mustClose(s, closed)
	})
	t.Run("正常", func(t *testing.T) {
		s, closed := open()
		SessionService.Register(s)
		select {
		case <-closed:
			t.Fatal("正常的会话被关闭")
		case <-time.After(200 * time.Millisecond):
		}
		if session.GlobalSessionManager.GetById(s.ID) != s {
			t.Error("会话没有登记")
		}
	})
}
