// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"testing"

	"next-terminal/server/common/nt"
	"next-terminal/server/model"
)

func TestDisconnectIfUnusedKeepsConnectedSession(t *testing.T) {
	ctx := tctx
	unused := model.Session{ID: "sess-unused-f4a7", AssetId: "asset-f4a7", Protocol: "ssh", IP: "10.0.0.1", Port: 22, Username: "root", Password: "secret-unused", Status: nt.NoConnect}
	live := model.Session{ID: "sess-live-f4a7", AssetId: "asset-f4a7", Protocol: "ssh", IP: "10.0.0.1", Port: 22, Username: "root", Password: "secret-live", Status: nt.Connected}
	for _, s := range []*model.Session{&unused, &live} {
		if err := SessionRepository.Create(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_ = SessionRepository.DeleteById(ctx, unused.ID)
		_ = SessionRepository.DeleteById(ctx, live.ID)
	})

	ok, err := SessionRepository.DisconnectIfUnused(ctx, unused.ID, 806, "创建SSH客户端失败：connection refused")
	if err != nil || !ok {
		t.Fatalf("unused disconnect: ok=%v err=%v", ok, err)
	}
	got, err := SessionRepository.FindById(ctx, unused.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != nt.Disconnected || got.Password != "-" || got.Code != 806 || got.Message == "" || !got.Reviewed {
		t.Fatalf("unused session not closed cleanly: %+v", got)
	}

	ok, err = SessionRepository.DisconnectIfUnused(ctx, live.ID, 806, "should-not-apply")
	if err != nil || ok {
		t.Fatalf("live disconnect: ok=%v err=%v", ok, err)
	}
	got, err = SessionRepository.FindById(ctx, live.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != nt.Connected || got.Password != "secret-live" {
		t.Fatalf("connected session was modified: %+v", got)
	}

	deleted, err := SessionRepository.DeleteIfUnused(ctx, live.ID)
	if err != nil || deleted {
		t.Fatalf("delete live: deleted=%v err=%v", deleted, err)
	}
	if _, err := SessionRepository.FindById(ctx, live.ID); err != nil {
		t.Fatal("connected session was deleted")
	}
}

func TestMarkConnectedIgnoresMissingAndLiveRows(t *testing.T) {
	ctx := tctx
	unused := model.Session{ID: "sess-mark-f4a7", AssetId: "asset-f4a7", Protocol: "ssh", IP: "10.0.0.3", Port: 22, Username: "root", Password: "secret-mark", Status: nt.NoConnect}
	live := model.Session{ID: "sess-mark-live-f4a7", AssetId: "asset-f4a7", Protocol: "ssh", IP: "10.0.0.3", Port: 22, Username: "root", Password: "secret-live", Status: nt.Connected}
	for _, s := range []*model.Session{&unused, &live} {
		if err := SessionRepository.Create(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_ = SessionRepository.DeleteById(ctx, unused.ID)
		_ = SessionRepository.DeleteById(ctx, live.ID)
	})

	ok, err := SessionRepository.MarkConnected(ctx, unused.ID, &model.Session{ConnectionId: unused.ID, Width: 80, Height: 24})
	if err != nil || !ok {
		t.Fatalf("mark unused: ok=%v err=%v", ok, err)
	}
	got, err := SessionRepository.FindById(ctx, unused.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != nt.Connected || got.Password != "secret-mark" || got.Width != 80 {
		t.Fatalf("unused session was not marked connected: %+v", got)
	}
	ok, err = SessionRepository.MarkConnected(ctx, unused.ID, &model.Session{Width: 40})
	if err != nil || ok {
		t.Fatalf("second mark: ok=%v err=%v", ok, err)
	}

	ok, err = SessionRepository.MarkConnected(ctx, live.ID, &model.Session{Width: 10})
	if err != nil || ok {
		t.Fatalf("mark live: ok=%v err=%v", ok, err)
	}
	got, err = SessionRepository.FindById(ctx, live.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != nt.Connected || got.Password != "secret-live" || got.Width == 10 {
		t.Fatalf("connected session was modified: %+v", got)
	}

	ok, err = SessionRepository.MarkConnected(ctx, "missing-session-f4a7", &model.Session{Width: 80})
	if err != nil || ok {
		t.Fatalf("mark missing: ok=%v err=%v", ok, err)
	}
}

func TestDeleteIfUnusedRemovesAbandonedSession(t *testing.T) {
	ctx := tctx
	s := model.Session{ID: "sess-drop-f4a7", AssetId: "asset-f4a7", Protocol: "ssh", IP: "10.0.0.2", Port: 22, Username: "root", Password: "secret-drop", Status: nt.NoConnect}
	if err := SessionRepository.Create(ctx, &s); err != nil {
		t.Fatal(err)
	}
	deleted, err := SessionRepository.DeleteIfUnused(ctx, s.ID)
	if err != nil || !deleted {
		t.Fatalf("delete unused: deleted=%v err=%v", deleted, err)
	}
	if _, err := SessionRepository.FindById(ctx, s.ID); err == nil {
		t.Fatal("abandoned session still exists")
	}
	deleted, err = SessionRepository.DeleteIfUnused(ctx, s.ID)
	if err != nil || deleted {
		t.Fatalf("second delete: deleted=%v err=%v", deleted, err)
	}
}
