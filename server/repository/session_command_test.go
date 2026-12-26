// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"testing"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/model"
	"next-terminal/server/utils"
)

// 保存命令会累加会话命令数；关键字里的 % _ 按字面匹配；删除会话时连带删除命令
func TestSessionCommands(t *testing.T) {
	ctx := tctx
	sess := model.Session{ID: utils.UUID(), Status: "disconnected", ClientIP: "10.0.0.8", Username: "root"}
	if err := SessionRepository.Create(ctx, &sess); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = SessionRepository.DeleteById(ctx, sess.ID) }()

	base := time.Now()
	for i, cmd := range []string{"ls -la", "df -h", "echo 100%", "echo 100x"} {
		item := model.SessionCommand{ID: utils.UUID(), SessionId: sess.ID, Command: cmd, Created: common.NewJsonTime(base.Add(time.Duration(i) * time.Second))}
		if err := SessionCommandRepository.Create(ctx, &item); err != nil {
			t.Fatal(err)
		}
	}

	got, err := SessionRepository.FindById(ctx, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.CommandCount != 4 {
		t.Errorf("command count = %d, want 4", got.CommandCount)
	}

	items, total, err := SessionCommandRepository.Find(ctx, 1, 10, sess.ID, "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if total != 4 || len(items) != 4 || items[0].Command != "echo 100x" || items[0].ClientIP != "10.0.0.8" || items[0].Username != "root" {
		t.Errorf("paging = %d %+v", total, items)
	}

	items, total, _ = SessionCommandRepository.Find(ctx, 1, 10, sess.ID, "", "", "100%", "")
	if total != 1 || len(items) != 1 || items[0].Command != "echo 100%" {
		t.Errorf("keyword 100%% = %d %+v", total, items)
	}

	if err := SessionCommandRepository.DeleteBySessionId(ctx, sess.ID); err != nil {
		t.Fatal(err)
	}
	if _, total, _ = SessionCommandRepository.Find(ctx, 1, 10, sess.ID, "", "", "", ""); total != 0 {
		t.Errorf("after delete total = %d", total)
	}
}
