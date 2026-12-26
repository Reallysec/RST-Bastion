// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/global/session"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

func connectedSession(t *testing.T, connectedAt time.Time) string {
	t.Helper()
	s := &model.Session{ID: utils.UUID(), Protocol: nt.SSH, Status: nt.Connected, Mode: nt.Native,
		ConnectedTime: common.JsonTime{Time: connectedAt}}
	if err := repository.SessionRepository.Create(tctx, s); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.SessionRepository.DeleteById(tctx, s.ID) })
	return s.ID
}

func sessionStatus(t *testing.T, id string) string {
	t.Helper()
	s, err := repository.SessionRepository.FindById(tctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return s.Status
}

// 数据库里“已连接”但会话管理器里没有连接的会话（断开时更新失败遗留）由定时任务改为已断开；
// 刚连上、还没加入管理器的会话，以及管理器里仍在的会话不动
func TestMarkOrphanedSessions(t *testing.T) {
	old := time.Now().Add(-10 * time.Minute)
	orphan := connectedSession(t, old)
	fresh := connectedSession(t, time.Now())
	live := connectedSession(t, old)
	session.GlobalSessionManager.Add(&session.Session{ID: live})
	t.Cleanup(func() { session.GlobalSessionManager.Take(live) })

	// 第一轮只记为可疑，不标记（正常关闭时会话先离开管理器、再写数据库）
	SessionService.MarkOrphanedSessions()
	if st := sessionStatus(t, orphan); st != nt.Connected {
		t.Fatalf("orphan marked after a single sweep: %s", st)
	}
	if n := SessionService.MarkOrphanedSessions(); n < 1 {
		t.Fatalf("marked %d orphaned sessions", n)
	}
	if st := sessionStatus(t, orphan); st != nt.Disconnected {
		t.Fatalf("orphan status = %s", st)
	}
	if st := sessionStatus(t, fresh); st != nt.Connected {
		t.Fatalf("session within grace period status = %s", st)
	}
	if st := sessionStatus(t, live); st != nt.Connected {
		t.Fatalf("live session status = %s", st)
	}
	got, _ := repository.SessionRepository.FindById(tctx, orphan)
	if got.Message != "连接已不存在" || got.DisconnectedTime.IsZero() {
		t.Fatalf("orphan not closed properly: %+v", got)
	}
}

// DisDBSess：会话不存在时不重试（立即返回）；已连接的会话改为已断开并清除凭据
func TestDisDBSessMarksDisconnected(t *testing.T) {
	start := time.Now()
	SessionService.DisDBSess(utils.UUID(), 0, "x")
	if time.Since(start) > 200*time.Millisecond {
		t.Fatal("retried a missing session")
	}
	id := connectedSession(t, time.Now())
	SessionService.DisDBSess(id, 200, "用户正常退出")
	got, _ := repository.SessionRepository.FindById(tctx, id)
	if got.Status != nt.Disconnected || got.Code != 200 || got.Password != "-" {
		t.Fatalf("session after DisDBSess: %+v", got)
	}
}

// 正在关闭的会话（已离开管理器、断开状态还没写入）不被当作遗留；真正关闭写入的原因不会被清理覆盖
func TestOrphanSweepKeepsRealCloseReason(t *testing.T) {
	id := connectedSession(t, time.Now().Add(-10*time.Minute))
	m := session.GlobalSessionManager
	m.MarkClosing(id)
	SessionService.MarkOrphanedSessions()
	SessionService.MarkOrphanedSessions()
	if st := sessionStatus(t, id); st != nt.Connected {
		t.Fatalf("closing session marked as orphan: %s", st)
	}
	SessionService.DisDBSess(id, 200, "用户正常退出")
	m.DoneClosing(id)
	if m.IsClosing(id) {
		t.Fatal("still closing")
	}
	SessionService.MarkOrphanedSessions()
	SessionService.MarkOrphanedSessions()
	got, _ := repository.SessionRepository.FindById(tctx, id)
	if got.Message != "用户正常退出" || got.Code != 200 {
		t.Fatalf("real close reason overwritten: %+v", got)
	}
	// 已断开后再关闭一次：不覆盖第一次的原因
	SessionService.DisDBSess(id, 500, "另一个原因")
	got, _ = repository.SessionRepository.FindById(tctx, id)
	if got.Message != "用户正常退出" {
		t.Fatalf("second close overwrote reason: %+v", got)
	}
}

// CloseSessionById 更新数据库时不持有全局锁：另一个会话的关闭不必等它
func TestCloseSessionByIdDBWriteOutsideLock(t *testing.T) {
	id := connectedSession(t, time.Now())
	SessionService.CloseSessionById(id, 200, "正常退出")
	if st := sessionStatus(t, id); st != nt.Disconnected {
		t.Fatalf("status = %s", st)
	}
	if session.GlobalSessionManager.IsClosing(id) {
		t.Fatal("closing mark left behind")
	}
	if !mutex.TryLock() {
		t.Fatal("global session mutex left locked")
	}
	mutex.Unlock()
}

// 另一次关闭已取走会话、还没写入断开状态时（如管理员强制断开），连接断开引起的第二次关闭不写数据库，
// 断开原因以取走会话的那次为准
func TestSecondCloseLeavesForcedReason(t *testing.T) {
	id := connectedSession(t, time.Now())
	m := session.GlobalSessionManager
	m.MarkClosing(id) // 强制断开进行中：会话已从管理器取出
	SessionService.CloseSessionById(id, 0, "用户正常退出")
	if st := sessionStatus(t, id); st != nt.Connected {
		t.Fatalf("second close wrote status %s before the forced close", st)
	}
	SessionService.DisDBSess(id, 802, "管理员强制关闭了此会话")
	m.DoneClosing(id)
	got, _ := repository.SessionRepository.FindById(tctx, id)
	if got.Code != 802 || got.Message != "管理员强制关闭了此会话" {
		t.Fatalf("forced reason lost: %+v", got)
	}
	if m.IsClosing(id) {
		t.Fatal("closing mark left behind")
	}
}
