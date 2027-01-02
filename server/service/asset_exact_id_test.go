// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"strings"
	"testing"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/dto"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

// MySQL 按 ID 查找不区分大小写：换成大写的资产 ID 不能跳过资产上带命令过滤器的授权，改用节点上没有过滤器的授权
func TestAssetIDMustMatchExactly(t *testing.T) {
	user, asset := testUser(t, "exact-user"), testAsset(t, "exact-asset")
	node := &model.AssetNode{ID: utils.UUID(), Name: "exact-node", Created: common.NowJsonTime()}
	ref := &model.AssetNodeRef{ID: utils.UUID(), AssetId: asset.ID, NodeId: node.ID}
	filter := &model.CommandFilter{ID: utils.UUID(), Name: "exact-filter", Created: common.NowJsonTime()}
	for _, row := range []any{node, ref, filter} {
		if err := tdb().Create(row).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tdb().Delete(row) })
	}
	t.Cleanup(func() { tdb().Where("user_id = ?", user.ID).Delete(&model.Authorised{}) })
	if err := AuthorisedService.AuthorisedAssets(tctx, &dto.AuthorisedAsset{AssetIds: []string{asset.ID}, UserId: user.ID, CommandFilterId: filter.ID}); err != nil {
		t.Fatal(err)
	}
	if err := AuthorisedService.AuthorisedNodes(tctx, &dto.AuthorisedNode{NodeIds: []string{node.ID}, UserId: user.ID}); err != nil {
		t.Fatal(err)
	}
	sess, err := SessionService.Create(tctx, "127.0.0.1", asset.ID, "", nt.Terminal, user)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.SessionRepository.DeleteById(tctx, sess.ID) })
	if sess.CommandFilterId != filter.ID {
		t.Fatalf("命令过滤器是 %q", sess.CommandFilterId)
	}
	for _, id := range []string{strings.ToUpper(asset.ID), asset.ID + " "} {
		if s, err := SessionService.Create(tctx, "127.0.0.1", id, "", nt.Terminal, user); err == nil {
			_ = repository.SessionRepository.DeleteById(tctx, s.ID)
			t.Errorf("用 %q 建立了会话，命令过滤器是 %q", id, s.CommandFilterId)
		}
	}
}
