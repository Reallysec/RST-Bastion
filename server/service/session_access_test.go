// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"

	"next-terminal/server/common/nt"
	"next-terminal/server/model"
	"next-terminal/server/repository"
)

func TestCreateSessionDoesNotCountAsAccess(t *testing.T) {
	ctx := tctx
	asset := model.Asset{
		ID:          "asset-access-f4a7",
		Name:        "access-f4a7",
		Protocol:    nt.SSH,
		IP:          "127.0.0.1",
		Port:        1,
		AccountType: nt.Custom,
		Username:    "root",
		Password:    "-",
		Active:      true,
	}
	if err := repository.AssetRepository.Create(ctx, &asset); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = repository.AssetRepository.DeleteById(ctx, asset.ID)
	})

	user := &model.User{ID: SuperAdminID, Type: nt.TypeAdmin}
	sess, err := SessionService.Create(tctx, "127.0.0.1", asset.ID, "", nt.Native, user)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = repository.SessionRepository.DeleteById(ctx, sess.ID)
	})

	got, err := repository.AssetRepository.FindById(ctx, asset.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.LastAccessTime.IsZero() {
		t.Fatalf("creating a session updated last access: %v", got.LastAccessTime)
	}

	SessionService.NoteAssetAccess(asset.ID)
	got, err = repository.AssetRepository.FindById(ctx, asset.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastAccessTime.IsZero() {
		t.Fatal("successful connect did not record last access")
	}

	SessionService.FailUnused(sess.ID, 806, "创建SSH客户端失败：connection refused")
	closed, err := repository.SessionRepository.FindById(ctx, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if closed.Status != nt.Disconnected || closed.Password != "-" {
		t.Fatalf("failed connect left session %s with password %q", closed.Status, closed.Password)
	}
}
