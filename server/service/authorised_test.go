// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"next-terminal/server/common"
	"next-terminal/server/dto"
	"next-terminal/server/model"
	"next-terminal/server/utils"
	"testing"
	"time"
)

// 同一资产有多条授权时按会话使用的账号选：管理员授权只允许 root，工单授权允许 deploy 并带命令过滤
func TestPickAuthorisedByAccount(t *testing.T) {
	permanent := model.Authorised{ID: "p", Accounts: "root"}
	ticket := model.Authorised{ID: "t", Accounts: "deploy", CommandFilterId: "cf", TicketId: "tk"}
	all := model.Authorised{ID: "a"}
	cands := []model.Authorised{permanent, ticket}
	if got := PickAuthorised(cands, "deploy"); got == nil || got.ID != "t" {
		t.Fatalf("deploy -> %+v, want ticket grant", got)
	}
	if got := PickAuthorised(cands, "root"); got == nil || got.ID != "p" {
		t.Fatalf("root -> %+v, want permanent grant", got)
	}
	if got := PickAuthorised(cands, "oracle"); got != nil {
		t.Fatalf("oracle -> %+v, want none", got)
	}
	// 多条都允许该账号时优先带命令过滤器的那条（不因为另一条授权放开限制）
	if got := PickAuthorised([]model.Authorised{all, {ID: "f", CommandFilterId: "cf"}}, "root"); got == nil || got.ID != "f" {
		t.Fatalf("filter preferred -> %+v", got)
	}
}

// 工单授权没有指定命令过滤器、授权策略时，沿用组或节点上仍然有效的授权的设置，不因为换了账号而放开
func TestTicketGrantInheritsRestrictions(t *testing.T) {
	group := model.Authorised{ID: "g", UserGroupId: "grp", Accounts: "app", CommandFilterId: "cf-group", StrategyId: "st-group"}
	ticket := model.Authorised{ID: "t", Accounts: "root", TicketId: "tk"}
	got := PickAuthorised([]model.Authorised{group, ticket}, "root")
	if got == nil || got.ID != "t" || got.CommandFilterId != "cf-group" || got.StrategyId != "st-group" {
		t.Fatalf("root -> %+v, want ticket grant with the group's filter and strategy", got)
	}
	// 审批人指定的设置保留
	chosen := model.Authorised{ID: "t", Accounts: "root", TicketId: "tk", CommandFilterId: "cf-ticket", StrategyId: "st-ticket"}
	if got := PickAuthorised([]model.Authorised{group, chosen}, "root"); got.CommandFilterId != "cf-ticket" || got.StrategyId != "st-ticket" {
		t.Fatalf("approver choice -> %+v", got)
	}
	// 只有工单授权时不变；候选切片本身不被改动
	cands := []model.Authorised{ticket}
	if got := PickAuthorised(cands, "root"); got.CommandFilterId != "" || got.StrategyId != "" {
		t.Fatalf("ticket only -> %+v", got)
	}
	cands = []model.Authorised{group, ticket}
	PickAuthorised(cands, "root")
	if cands[1].CommandFilterId != "" {
		t.Fatal("candidates were modified")
	}
}

// 会话按账号匹配到工单授权（而不是先找到的那条管理员授权）
func TestAuthorisedForSessionAccount(t *testing.T) {
	ctx := tctx
	user := testUser(t, "m1-user")
	asset := testAsset(t, "m1-asset")
	if err := AuthorisedService.AuthorisedAssets(ctx, &dto.AuthorisedAsset{AssetIds: []string{asset.ID}, UserId: user.ID, Accounts: "root"}); err != nil {
		t.Fatal(err)
	}
	grant := &model.Authorised{ID: utils.UUID(), AssetId: asset.ID, UserId: user.ID, Accounts: "deploy", CommandFilterId: "cf-ticket",
		TicketId: "tk-m1", ValidTo: time.Now().Add(time.Hour).UnixMilli(), Created: common.NowJsonTime()}
	if err := tdb().Create(grant).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tdb().Where("user_id = ?", user.ID).Delete(&model.Authorised{}) })
	got, err := AuthorisedService.GetAuthorisedFor(tctx, user.ID, asset.ID, "deploy")
	if err != nil || got == nil || got.ID != grant.ID {
		t.Fatalf("deploy -> %+v %v, want ticket grant", got, err)
	}
	got, _ = AuthorisedService.GetAuthorisedFor(tctx, user.ID, asset.ID, "root")
	if got == nil || got.TicketId != "" {
		t.Fatalf("root -> %+v, want admin grant", got)
	}
}
