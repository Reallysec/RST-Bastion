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

func TestTunnelClaimBlocksCancel(t *testing.T) {
	ctx := tctx
	id := "sess-claim-f4a7"
	row := model.Session{ID: id, AssetId: "asset-f4a7", Protocol: "ssh", IP: "10.1.0.8", Port: 22, Username: "root", Password: "secret-claim", Status: nt.NoConnect}
	if err := repository.SessionRepository.Create(ctx, &row); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		tunnelClaims.Delete(id)
		_ = repository.SessionRepository.DeleteById(ctx, id)
	})

	release, ok := reserveTunnel(id)
	if !ok {
		t.Fatal("tunnel reserve")
	}
	if _, claimed := reserveTunnel(id); claimed {
		t.Fatal("cancel reserved a session the tunnel already holds")
	}
	got, err := repository.SessionRepository.FindById(ctx, id)
	if err != nil || got.Status != nt.NoConnect || got.Password != "secret-claim" {
		t.Fatalf("claimed session changed: %+v %v", got, err)
	}
	release()

	cancelRelease, ok := reserveTunnel(id)
	if !ok {
		t.Fatal("cancel reserve")
	}
	deleted, err := service.SessionService.DropUnused(id)
	cancelRelease()
	if err != nil || !deleted {
		t.Fatalf("delete unused: deleted=%v err=%v", deleted, err)
	}
	marked, err := repository.SessionRepository.MarkConnected(ctx, id, &model.Session{Width: 80, Height: 24})
	if err != nil || marked {
		t.Fatalf("mark deleted session: marked=%v err=%v", marked, err)
	}
}
