// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/config"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

func TestAuditRetentionDefaults(t *testing.T) {
	for _, c := range []struct {
		name          string
		props         map[string]string
		saved, locked string
	}{
		{"全新安装", nil, "360", "true"},
		{"录像 30 天", map[string]string{PropRecordingSavedLimit: "30"}, "360", "false"},
		{"录像 360 天", map[string]string{PropRecordingSavedLimit: "360"}, "360", "false"},
		{"录像 720 天", map[string]string{PropRecordingSavedLimit: "720"}, "720", "false"},
		{"永久", map[string]string{PropRecordingSavedLimit: "-"}, "-", "false"},
	} {
		got := auditRetentionDefaults(c.props)
		if got[PropAuditSavedLimit] != c.saved || got[PropAuditDeleteLocked] != c.locked {
			t.Errorf("%s：%v", c.name, got)
		}
	}
}

func TestAuditRetentionDays(t *testing.T) {
	for _, c := range []struct {
		audit, recording string
		days             int
		limited          bool
	}{
		{"360", "30", 360, true},
		{"30", "180", 180, true}, // 不短于录像
		{"360", "", 0, false},    // 录像永久时会话也不能删
		{"", "30", 0, false},
		{"abc", "30", 0, false},
	} {
		setProps(t, map[string]interface{}{PropAuditSavedLimit: c.audit, PropRecordingSavedLimit: c.recording})
		if days, limited := auditRetentionDays(); days != c.days || limited != c.limited {
			t.Errorf("审计 %q 录像 %q：%d %v", c.audit, c.recording, days, limited)
		}
	}
}

// endedSession 建一个 daysAgo 天前结束、有录像文件、一条命令和一条 SQL 的会话
func endedSession(t *testing.T, daysAgo int, status string) (id, file string) {
	t.Helper()
	id = utils.UUID()
	file = filepath.Join(config.GlobalCfg.Guacd.Recording, id, "recording.cast")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	at := common.JsonTime{Time: time.Now().AddDate(0, 0, -daysAgo)}
	if err := repository.SessionRepository.Create(tctx, &model.Session{ID: id, Protocol: nt.SSH, Mode: nt.Native, Status: status, Recording: file, ConnectedTime: at}); err != nil {
		t.Fatal(err)
	}
	if err := repository.SessionCommandRepository.Create(tctx, &model.SessionCommand{ID: utils.UUID(), SessionId: id, Command: "ls", Created: at}); err != nil {
		t.Fatal(err)
	}
	if err := repository.DbStatementRepository.Create(tctx, &model.DbStatement{ID: utils.UUID(), SessionId: id, Statement: "select 1", Created: at}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = repository.SessionRepository.DeleteById(tctx, id)
		_ = repository.SessionCommandRepository.DeleteBySessionId(tctx, id)
		_ = repository.DbStatementRepository.DeleteBySessionId(tctx, id)
	})
	return id, file
}

func auditCounts(t *testing.T, id string) (commands, statements int64) {
	t.Helper()
	_, commands, err := repository.SessionCommandRepository.Find(tctx, 1, 10, id, "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	_, statements, err = repository.DbStatementRepository.Find(tctx, repository.DbStatementQuery{PageIndex: 1, PageSize: 10, SessionId: id})
	if err != nil {
		t.Fatal(err)
	}
	return commands, statements
}

// 录像到期只删文件，会话、命令和 SQL 日志留到审计保留时长
func TestRecordingExpiresBeforeAudit(t *testing.T) {
	old := config.GlobalCfg.Guacd.Recording
	config.GlobalCfg.Guacd.Recording = t.TempDir()
	t.Cleanup(func() { config.GlobalCfg.Guacd.Recording = old })
	setProps(t, map[string]interface{}{PropRecordingSavedLimit: "30", PropAuditSavedLimit: "360"})

	recent, recentFile := endedSession(t, 29, nt.Disconnected)
	expired, expiredFile := endedSession(t, 31, nt.Disconnected)
	live, liveFile := endedSession(t, 400, nt.Connected)
	ancient, _ := endedSession(t, 361, nt.Disconnected)

	SessionService.CleanExpiredRecordings()
	SessionService.CleanExpiredSessions()

	for _, f := range []string{recentFile, liveFile} {
		if !utils.FileExists(f) {
			t.Errorf("不该删除的录像被删除：%s", f)
		}
	}
	if utils.FileExists(expiredFile) {
		t.Error("过期录像没有删除")
	}
	s, err := repository.SessionRepository.FindById(tctx, expired)
	if err != nil {
		t.Fatalf("录像到期后会话记录不该删除：%v", err)
	}
	if !s.RecordingExpired || s.Recording != "-" {
		t.Errorf("没有标记录像已删除：%q %v", s.Recording, s.RecordingExpired)
	}
	for _, id := range []string{recent, expired, live} {
		if c, st := auditCounts(t, id); c != 1 || st != 1 {
			t.Errorf("命令 %d 条、SQL %d 条，应各剩 1 条", c, st)
		}
	}
	if _, err := repository.SessionRepository.FindById(tctx, ancient); err == nil {
		t.Error("超过审计保留时长的会话没有删除")
	}
	if c, st := auditCounts(t, ancient); c != 0 || st != 0 {
		t.Errorf("过期会话还剩命令 %d 条、SQL %d 条", c, st)
	}
}

// 强制下线只结束仍在线的登录，日志保留；重复执行和失败的登录记录不受影响
func TestLogoutLoginsKeepsLog(t *testing.T) {
	alive, failed := utils.LongUUID(), utils.LongUUID()
	for id, state := range map[string]string{alive: "1", failed: "0"} {
		if err := repository.LoginLogRepository.Create(tctx, &model.LoginLog{ID: id, Username: "kick-" + id[:8], State: state, LoginTime: common.NowJsonTime()}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = repository.LoginLogRepository.DeleteById(tctx, id) })
	}
	if err := UserService.LogoutLogins([]string{alive, failed, "missing"}); err != nil {
		t.Fatal(err)
	}
	if l, err := repository.LoginLogRepository.FindById(tctx, alive); err != nil || l.LogoutTime.IsZero() {
		t.Fatalf("在线登录没有下线：%v %v", l.LogoutTime, err)
	}
	if l, err := repository.LoginLogRepository.FindById(tctx, failed); err != nil || !l.LogoutTime.IsZero() {
		t.Fatalf("失败的登录记录被改动：%v %v", l.LogoutTime, err)
	}
}
