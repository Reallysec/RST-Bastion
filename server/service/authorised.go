// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"

	"next-terminal/server/common"
	"next-terminal/server/dto"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pkg/errors"
	"gorm.io/gorm"
)

var AuthorisedService = new(authorisedService)

type authorisedService struct {
	baseService
}

// normalizeAccountNames 整理授权限定的账号用户名：去空白、去重，逗号分隔；空表示不限
func normalizeAccountNames(s string) string {
	seen := map[string]bool{}
	var out []string
	for _, name := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '，' || r == '\n' }) {
		name = strings.TrimSpace(name)
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return strings.Join(out, ",")
}

// validWindow 校验有效期：结束时间必须晚于开始时间
func validWindow(from, to int64) error {
	if from < 0 || to < 0 {
		return errors.New("有效期不正确")
	}
	if to != 0 && to <= from {
		return errors.New("授权结束时间必须晚于开始时间")
	}
	return nil
}

func (s authorisedService) AuthorisedAssets(ctx context.Context, item *dto.AuthorisedAsset) error {
	if err := validWindow(item.ValidFrom, item.ValidTo); err != nil {
		return err
	}
	if len(item.AssetIds) == 0 {
		return nil
	}
	if (item.UserId == "") == (item.UserGroupId == "") {
		return errors.New("必须且只能指定用户或用户组之一")
	}
	if err := s.checkGrantRefs(ctx, item.AssetIds, item.UserId, item.UserGroupId, item.StrategyId, item.CommandFilterId); err != nil {
		return err
	}
	return s.Transaction(ctx, func(ctx context.Context) error {

		var items []model.Authorised
		for _, assetId := range item.AssetIds {

			id := utils.Sign([]string{assetId, item.UserId, item.UserGroupId})

			if err := repository.AuthorisedRepository.DeleteById(ctx, id); err != nil {
				return err
			}

			authorised := model.Authorised{
				ID:              id,
				AssetId:         assetId,
				CommandFilterId: item.CommandFilterId,
				StrategyId:      item.StrategyId,
				ValidFrom:       item.ValidFrom,
				ValidTo:         item.ValidTo,
				Accounts:        normalizeAccountNames(item.Accounts),
				UserId:          item.UserId,
				UserGroupId:     item.UserGroupId,
				Created:         common.NowJsonTime(),
			}
			items = append(items, authorised)
		}

		return repository.AuthorisedRepository.CreateInBatches(ctx, items)
	})
}

func (s authorisedService) AuthorisedUsers(ctx context.Context, item *dto.AuthorisedUser) error {
	if err := validWindow(item.ValidFrom, item.ValidTo); err != nil {
		return err
	}
	if len(item.UserIds) == 0 {
		return nil
	}
	if item.AssetId == "" {
		return errors.New("缺少资产")
	}
	for _, uid := range item.UserIds {
		if err := s.checkGrantRefs(ctx, []string{item.AssetId}, uid, "", item.StrategyId, item.CommandFilterId); err != nil {
			return err
		}
	}
	return s.Transaction(ctx, func(ctx context.Context) error {

		var items []model.Authorised
		for _, userId := range item.UserIds {

			id := utils.Sign([]string{item.AssetId, userId, ""})

			if err := repository.AuthorisedRepository.DeleteById(ctx, id); err != nil {
				return err
			}

			authorised := model.Authorised{
				ID:              id,
				AssetId:         item.AssetId,
				CommandFilterId: item.CommandFilterId,
				StrategyId:      item.StrategyId,
				ValidFrom:       item.ValidFrom,
				ValidTo:         item.ValidTo,
				Accounts:        normalizeAccountNames(item.Accounts),
				UserId:          userId,
				UserGroupId:     "",
				Created:         common.NowJsonTime(),
			}
			items = append(items, authorised)
		}

		return repository.AuthorisedRepository.CreateInBatches(ctx, items)
	})
}

func (s authorisedService) AuthorisedUserGroups(ctx context.Context, item *dto.AuthorisedUserGroup) error {
	if err := validWindow(item.ValidFrom, item.ValidTo); err != nil {
		return err
	}
	if len(item.UserGroupIds) == 0 {
		return nil
	}
	if item.AssetId == "" {
		return errors.New("缺少资产")
	}
	for _, gid := range item.UserGroupIds {
		if err := s.checkGrantRefs(ctx, []string{item.AssetId}, "", gid, item.StrategyId, item.CommandFilterId); err != nil {
			return err
		}
	}
	return s.Transaction(ctx, func(ctx context.Context) error {

		var items []model.Authorised
		for _, userGroupId := range item.UserGroupIds {

			id := utils.Sign([]string{item.AssetId, "", userGroupId})

			if err := repository.AuthorisedRepository.DeleteById(ctx, id); err != nil {
				return err
			}

			authorised := model.Authorised{
				ID:              id,
				AssetId:         item.AssetId,
				CommandFilterId: item.CommandFilterId,
				StrategyId:      item.StrategyId,
				ValidFrom:       item.ValidFrom,
				ValidTo:         item.ValidTo,
				Accounts:        normalizeAccountNames(item.Accounts),
				UserId:          "",
				UserGroupId:     userGroupId,
				Created:         common.NowJsonTime(),
			}
			items = append(items, authorised)
		}

		return repository.AuthorisedRepository.CreateInBatches(ctx, items)
	})
}

// GetAuthorised 用户对资产的授权（不区分账号），见 GetAuthorisedFor
func (s authorisedService) GetAuthorised(ctx context.Context, userId, assetId string) (*model.Authorised, error) {
	return s.GetAuthorisedFor(ctx, userId, assetId, "")
}

// GetAuthorisedFor 用户用某个登录账号（username 为空表示不限）接入资产时适用的授权：
// 用户本人、所在用户组、所属节点上的授权以及经工单获得的授权都可能存在，只在允许该账号的授权中选。
// 有绑定命令过滤器的授权时优先用它（最严格），否则用户本人的授权优先，再按用户组 ID 顺序取第一条；
// 原实现取到用户本人的授权就返回，一条不过滤的授权会让用户组授权上的命令过滤失效，且结果依赖数据库返回顺序。
// 长期授权限定了账号 app、工单批准了 root 时，用 root 接入会选中工单授权；工单授权没有指定的命令过滤、授权策略
// 沿用其他有效授权上的（见 inheritRestrictions）
func (s authorisedService) GetAuthorisedFor(ctx context.Context, userId, assetId, username string) (*model.Authorised, error) {
	candidates, err := s.AuthorisedCandidates(ctx, userId, assetId)
	if err != nil {
		return nil, err
	}
	return PickAuthorised(candidates, username), nil
}

// PickAuthorised 在有效的授权中选出允许该账号的一条（username 为空表示不限），见 GetAuthorisedFor
func PickAuthorised(candidates []model.Authorised, username string) *model.Authorised {
	var allowed []model.Authorised
	for _, c := range candidates {
		if username == "" || AccountAllowed(&c, username) {
			allowed = append(allowed, c)
		}
	}
	if len(allowed) == 0 {
		return nil
	}
	picked := allowed[0]
	for i := range allowed {
		if hasCommandFilter(&allowed[i]) {
			picked = allowed[i]
			break
		}
	}
	inheritRestrictions(&picked, candidates)
	return &picked
}

func hasCommandFilter(a *model.Authorised) bool {
	return a.CommandFilterId != "" && a.CommandFilterId != "-"
}

// inheritRestrictions 选中的是审批人没有指定命令过滤器或授权策略的工单授权时，沿用同一资产上
// 仍然有效的其他授权（本人、用户组、节点）的设置：否则长期授权限定了账号、工单批准了别的账号时，
// 用该账号接入就绕过了组或节点上的命令过滤和策略
func inheritRestrictions(picked *model.Authorised, candidates []model.Authorised) {
	if picked.TicketId == "" {
		return
	}
	for i := range candidates {
		c := &candidates[i]
		if c.TicketId != "" {
			continue
		}
		if !hasCommandFilter(picked) && hasCommandFilter(c) {
			picked.CommandFilterId = c.CommandFilterId
		}
		if picked.StrategyId == "" && c.StrategyId != "" {
			picked.StrategyId = c.StrategyId
		}
	}
}

// AuthorisedCandidates 用户对资产当前有效的全部授权
func (s authorisedService) AuthorisedCandidates(ctx context.Context, userId, assetId string) ([]model.Authorised, error) {
	// 只在 ctx 的组织内查找：其他组织的授权、资产不参与（docs/MULTI_ORG.md）
	var candidates []model.Authorised
	authorised, err := repository.AuthorisedRepository.FindById(ctx, utils.Sign([]string{assetId, userId, ""}))
	if err == nil {
		if authorised.ActiveAt(time.Now()) {
			candidates = append(candidates, authorised)
		}
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	groupIds, err := repository.UserGroupMemberRepository.FindUserGroupIdsByUserId(ctx, userId)
	if err != nil {
		return nil, err
	}
	sort.Strings(groupIds)
	for _, groupId := range groupIds {
		authorised, err := repository.AuthorisedRepository.FindById(ctx, utils.Sign([]string{assetId, "", groupId}))
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				continue
			}
			return nil, err
		}
		// 不在有效期内的授权视为不存在
		if !authorised.ActiveAt(time.Now()) {
			continue
		}
		candidates = append(candidates, authorised)
	}
	// 按节点授权：资产所属节点及其祖先节点上的授权都覆盖该资产
	nodeIds, err := AssetNodeService.NodeIdsCovering(ctx, assetId)
	if err != nil {
		return nil, err
	}
	sort.Strings(nodeIds)
	for _, nodeId := range nodeIds {
		keys := [][]string{{nodeGrantKey(nodeId), userId, ""}}
		for _, groupId := range groupIds {
			keys = append(keys, []string{nodeGrantKey(nodeId), "", groupId})
		}
		for _, k := range keys {
			authorised, err := repository.AuthorisedRepository.FindById(ctx, utils.Sign(k))
			if err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					continue
				}
				return nil, err
			}
			if authorised.ActiveAt(time.Now()) {
				candidates = append(candidates, authorised)
			}
		}
	}
	// 经工单获得的授权：ID 按工单生成，上面按 ID 查不到
	ticketGrants, err := repository.AuthorisedRepository.FindTicketGrantsByUserId(ctx, userId)
	if err != nil {
		return nil, err
	}
	for _, g := range ticketGrants {
		if !g.ActiveAt(time.Now()) {
			continue
		}
		if (g.AssetId != "" && g.AssetId == assetId) || (g.NodeId != "" && slices.Contains(nodeIds, g.NodeId)) {
			candidates = append(candidates, g)
		}
	}
	return candidates, nil
}

// nodeGrantKey 节点授权 ID 的组成部分，与资产授权的 Sign(assetId, userId, groupId) 区分开
func nodeGrantKey(nodeId string) string {
	return "node:" + nodeId
}

func (s authorisedService) AuthorisedNodes(ctx context.Context, item *dto.AuthorisedNode) error {
	if len(item.NodeIds) == 0 {
		return nil
	}
	if (item.UserId == "") == (item.UserGroupId == "") {
		return errors.New("必须且只能指定用户或用户组之一")
	}
	if err := validWindow(item.ValidFrom, item.ValidTo); err != nil {
		return err
	}
	nodeIds, err := AssetNodeService.ValidNodeIds(ctx, item.NodeIds)
	if err != nil {
		return err
	}
	if err := s.checkGrantRefs(ctx, nil, item.UserId, item.UserGroupId, item.StrategyId, item.CommandFilterId); err != nil {
		return err
	}
	return s.Transaction(ctx, func(ctx context.Context) error {
		var items []model.Authorised
		for _, nodeId := range nodeIds {
			id := utils.Sign([]string{nodeGrantKey(nodeId), item.UserId, item.UserGroupId})
			if err := repository.AuthorisedRepository.DeleteById(ctx, id); err != nil {
				return err
			}
			items = append(items, model.Authorised{
				ID:              id,
				NodeId:          nodeId,
				CommandFilterId: item.CommandFilterId,
				StrategyId:      item.StrategyId,
				UserId:          item.UserId,
				UserGroupId:     item.UserGroupId,
				ValidFrom:       item.ValidFrom,
				ValidTo:         item.ValidTo,
				Accounts:        normalizeAccountNames(item.Accounts),
				Created:         common.NowJsonTime(),
			})
		}
		if len(items) == 0 {
			return nil
		}
		return repository.AuthorisedRepository.CreateInBatches(ctx, items)
	})
}

// GrantedAssetIds 一组授权覆盖的资产：资产授权直接取资产，节点授权展开为节点及子节点下的资产。
// onlyActive 为 true 时跳过不在有效期内的授权
func (s authorisedService) GrantedAssetIds(ctx context.Context, grants []model.Authorised, onlyActive bool) ([]string, error) {
	now := time.Now()
	seen := map[string]bool{}
	var out, nodeIds []string
	for _, g := range grants {
		if onlyActive && !g.ActiveAt(now) {
			continue
		}
		if g.NodeId != "" {
			nodeIds = append(nodeIds, g.NodeId)
			continue
		}
		if g.AssetId != "" && !seen[g.AssetId] {
			seen[g.AssetId] = true
			out = append(out, g.AssetId)
		}
	}
	if len(nodeIds) > 0 {
		ids, err := AssetNodeService.AssetIdsUnder(ctx, nodeIds...)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out, nil
}

// checkGrantRefs 授权引用的资产、用户组、授权策略、命令过滤器必须属于当前组织，用户必须是当前组织成员。
// 授权 ID 按资产/节点生成，不校验时一个组织的管理员可以把其他组织的资产 ID 写进本组织的授权
func (s authorisedService) checkGrantRefs(ctx context.Context, assetIds []string, userId, userGroupId, strategyId, commandFilterId string) error {
	if ok, err := repository.ExistAllInOrg(ctx, "assets", assetIds); err != nil || !ok {
		return orNotFound(err, "资产")
	}
	if userGroupId != "" {
		if ok, err := repository.ExistAllInOrg(ctx, "user_groups", []string{userGroupId}); err != nil || !ok {
			return orNotFound(err, "用户组")
		}
	}
	if strategyId != "" {
		if ok, err := repository.ExistAllInOrg(ctx, "strategies", []string{strategyId}); err != nil || !ok {
			return orNotFound(err, "授权策略")
		}
	}
	if commandFilterId != "" && commandFilterId != "-" {
		if ok, err := repository.ExistAllInOrg(ctx, "command_filters", []string{commandFilterId}); err != nil || !ok {
			return orNotFound(err, "命令过滤器")
		}
	}
	if userId != "" {
		return checkOrgMembers(ctx, []string{userId})
	}
	return nil
}

func orNotFound(err error, what string) error {
	if err != nil {
		return err
	}
	return errors.New(what + "不存在或不属于当前组织")
}
