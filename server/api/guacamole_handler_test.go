// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"testing"

	"next-terminal/server/common/nt"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
)

func TestGuacStartPromotesOnFirstFrameOnly(t *testing.T) {
	calls := 0
	g := newGuacStart(func() bool { calls++; return true })
	for _, ins := range []string{"5.audio,1.1,31.audio/L16;", "4.size,2.-1,2.32,2.32;", "4.size,1.0,4.1024,3.768;"} {
		if !g.observe([]byte(ins)) {
			t.Fatalf("observe(%q) stopped forwarding", ins)
		}
	}
	if calls != 0 {
		t.Fatal("promoted before the first frame")
	}
	if !g.observe([]byte("4.sync,8.17689134;")) || !g.observe([]byte("4.sync,8.17689200;")) {
		t.Fatal("sync stopped forwarding")
	}
	if calls != 1 {
		t.Fatalf("promote calls = %d, want 1", calls)
	}
	// 连上之后 guacd 的 error 不改变结果
	g.observe([]byte("5.error,6.closed,3.519;"))
	if live, _, _ := g.end(NewTunnelError); !live {
		t.Fatal("live connection reported as failed")
	}
}

func TestGuacStartFailureUsesGuacdError(t *testing.T) {
	g := newGuacStart(func() bool { t.Fatal("promoted without a frame"); return false })
	g.observe([]byte("5.error,39.Connection failed (server unreachable?),3.519;"))
	g.observe([]byte("10.disconnect;"))
	live, code, reason := g.end(NewTunnelError)
	if live || code != 519 || reason != "连接未完成：Connection failed (server unreachable?)" {
		t.Fatalf("end = %v %d %q", live, code, reason)
	}
	// 结束后再来的画面不会再登记
	if !g.observe([]byte("4.sync,1.1;")) {
		t.Fatal("observe after end stopped forwarding")
	}
}

func TestGuacStartEndedBeforeAnyInstruction(t *testing.T) {
	g := newGuacStart(func() bool { return true })
	live, code, reason := g.end(NewTunnelError)
	if live || code != NewTunnelError || reason != "连接未完成" {
		t.Fatalf("end = %v %d %q", live, code, reason)
	}
}

func TestGuacStartPromoteRejected(t *testing.T) {
	g := newGuacStart(func() bool { return false })
	if g.observe([]byte("4.sync,1.1;")) {
		t.Fatal("forwarding continued after the session could not be marked connected")
	}
	if live, _, _ := g.end(NewTunnelError); live {
		t.Fatal("rejected session reported as live")
	}
}

// 目标不可达：会话记为失败（已审阅、清除凭证），不算资产的最后接入
func TestGuacdUnreachableRecordedAsFailure(t *testing.T) {
	ctx := tctx
	id, assetId := "sess-guac-fail-f4a7", "asset-guac-fail-f4a7"
	asset := model.Asset{ID: assetId, Name: "guac-fail-f4a7", Protocol: "rdp", IP: "10.9.9.9", Port: 3389}
	if err := repository.AssetRepository.Create(ctx, &asset); err != nil {
		t.Fatal(err)
	}
	row := model.Session{ID: id, AssetId: assetId, Protocol: "rdp", IP: "10.9.9.9", Port: 3389, Username: "u", Password: "secret-guac", Status: nt.NoConnect}
	if err := repository.SessionRepository.Create(ctx, &row); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = repository.SessionRepository.DeleteById(ctx, id)
		_ = repository.AssetRepository.DeleteById(ctx, assetId)
	})
	before, err := repository.AssetRepository.FindById(ctx, assetId)
	if err != nil {
		t.Fatal(err)
	}

	g := newGuacStart(func() bool { t.Fatal("promoted without a frame"); return false })
	g.observe([]byte("5.error,39.Connection failed (server unreachable?),3.519;"))
	live, code, reason := g.end(NewTunnelError)
	if live {
		t.Fatal("unreachable target reported as live")
	}
	service.SessionService.FailUnused(id, code, reason)

	got, err := repository.SessionRepository.FindById(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != nt.Disconnected || got.Code != 519 || got.Message != reason || !got.Reviewed || got.Password != "-" || got.Recording != "" {
		t.Fatalf("failed session = status %s code %d message %q reviewed %v password %q recording %q",
			got.Status, got.Code, got.Message, got.Reviewed, got.Password, got.Recording)
	}
	after, err := repository.AssetRepository.FindById(ctx, assetId)
	if err != nil {
		t.Fatal(err)
	}
	if after.LastAccessTime != before.LastAccessTime {
		t.Fatalf("last access changed: %v -> %v", before.LastAccessTime, after.LastAccessTime)
	}
}
