// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"

	"next-terminal/server/common"
	"next-terminal/server/dto"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

func TestNodeGrantCoversDescendants(t *testing.T) {
	ctx := tctx
	parent, err := AssetNodeService.Create(ctx, "", "e2e-node-"+utils.UUID()[:8])
	if err != nil {
		t.Fatal(err)
	}
	child, err := AssetNodeService.Create(ctx, parent.ID, "child")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = AssetNodeService.Delete(ctx, parent.ID) })

	if _, err := AssetNodeService.Create(ctx, parent.ID, "child"); err == nil {
		t.Fatal("duplicate sibling name accepted")
	}
	if err := AssetNodeService.Update(ctx, parent.ID, child.ID, "loop"); err == nil {
		t.Fatal("moving a node under its own child accepted")
	}

	asset := model.Asset{ID: utils.UUID(), Name: "node-test", Protocol: "ssh", IP: "10.9.9.9", Port: 22, AccountType: "custom", Created: common.NowJsonTime()}
	if err := repository.AssetRepository.Create(ctx, &asset); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = AssetService.DeleteById(tctx, asset.ID) })
	if err := repository.AssetNodeRepository.SetAssetNodes(ctx, asset.ID, []string{child.ID}); err != nil {
		t.Fatal(err)
	}

	userId := utils.UUID()
	if g, _ := AuthorisedService.GetAuthorised(tctx, userId, asset.ID); g != nil {
		t.Fatal("authorised before any grant")
	}
	if err := AuthorisedService.AuthorisedNodes(ctx, &dto.AuthorisedNode{NodeIds: []string{parent.ID}, UserId: userId, Accounts: "root"}); err != nil {
		t.Fatal(err)
	}
	g, err := AuthorisedService.GetAuthorised(tctx, userId, asset.ID)
	if err != nil || g == nil || g.NodeId != parent.ID || g.Accounts != "root" {
		t.Fatalf("grant on parent node does not cover asset in child: %+v %v", g, err)
	}
	ids, err := WorkerService.getAssetIdListByUserId(tctx, userId)
	if err != nil || len(ids) != 1 || ids[0] != asset.ID {
		t.Fatalf("worker asset list = %v %v", ids, err)
	}

	// 删除父节点：子节点、资产归属和节点授权一并删除，资产本身保留
	if err := AssetNodeService.Delete(ctx, parent.ID); err != nil {
		t.Fatal(err)
	}
	if g, _ := AuthorisedService.GetAuthorised(tctx, userId, asset.ID); g != nil {
		t.Fatal("node grant survived node deletion")
	}
	if _, err := repository.AssetRepository.FindById(ctx, asset.ID); err != nil {
		t.Fatal("asset deleted with its node")
	}
}
