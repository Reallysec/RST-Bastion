// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

var UserGroupService = new(userGroupService)

type userGroupService struct {
	baseService
}

// groupMu 串行化成员的修改：检查之后，写入前成员不能再变
var groupMu sync.Mutex

// checkMfaGroup 强制多因素认证由系统级管理员设置，可以按用户组生效。没有系统级角色的操作人（组织管理员）
// 不能靠改动这些用户组的成员绕过它
func checkMfaGroup(actorId string, g *model.UserGroup) error {
	if PropertyService.String(PropMfaEnforce, "off") != "selected" ||
		!slices.Contains(splitIDs(PropertyService.String(PropMfaEnforceGroups, "")), g.ID) || OrgService.HasSystemRole(actorId) {
		return nil
	}
	return fmt.Errorf("用户组「%s」用于强制多因素认证，调整它的成员需要系统级管理员", g.Name)
}

// checkLeaveOrg 移出组织会离开组织内的用户组，之后再加回来就不受强制多因素认证约束
func (service userGroupService) checkLeaveOrg(ctx context.Context, actorId, userId string) error {
	joined, err := repository.UserGroupMemberRepository.FindUserGroupIdsByUserId(ctx, userId)
	if err != nil {
		return err
	}
	groups, err := repository.UserGroupRepository.FindAll(ctx)
	if err != nil {
		return err
	}
	for i := range groups {
		if slices.Contains(joined, groups[i].ID) {
			if err := checkMfaGroup(actorId, &groups[i]); err != nil {
				return err
			}
		}
	}
	return nil
}

func (service userGroupService) deleteById(ctx context.Context, actorId, userGroupId string) error {
	groupMu.Lock()
	defer groupMu.Unlock()
	// 先在当前组织内确认用户组存在：成员关系是子表，不按组织过滤
	group, err := repository.UserGroupRepository.FindById(ctx, userGroupId)
	if err != nil {
		return err
	}
	if err := checkMfaGroup(actorId, &group); err != nil {
		return err
	}
	return service.Transaction(ctx, func(c context.Context) error {
		// 删除用户组
		if err := repository.UserGroupRepository.DeleteById(c, userGroupId); err != nil {
			return err
		}
		// 删除用户组与用户的关系
		if err := repository.UserGroupMemberRepository.DeleteByUserGroupId(c, userGroupId); err != nil {
			return err
		}
		// 删除用户组与资产的关系
		if err := repository.AuthorisedRepository.DeleteByUserGroupId(c, userGroupId); err != nil {
			return err
		}
		return nil
	})
}

func (service userGroupService) Create(ctx context.Context, name string, members []string) (model.UserGroup, error) {
	if err := checkOrgMembers(ctx, members); err != nil {
		return model.UserGroup{}, err
	}
	exist, err := repository.UserGroupRepository.ExistByName(ctx, name)
	if err != nil {
		return model.UserGroup{}, err
	}

	if exist {
		return model.UserGroup{}, nt.ErrNameAlreadyUsed
	}

	userGroupId := utils.UUID()
	userGroup := model.UserGroup{
		ID:      userGroupId,
		Created: common.NowJsonTime(),
		Name:    name,
	}

	return userGroup, service.Transaction(ctx, func(ctx context.Context) error {
		if err := repository.UserGroupRepository.Create(ctx, &userGroup); err != nil {
			return err
		}
		if len(members) > 0 {
			for _, member := range members {
				userGroupMember := model.UserGroupMember{
					ID:          utils.Sign([]string{userGroupId, member}),
					UserId:      member,
					UserGroupId: userGroupId,
				}
				if err := repository.UserGroupMemberRepository.Create(ctx, &userGroupMember); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func (service userGroupService) update(ctx context.Context, actorId, userGroupId string, name string, members []string) (err error) {
	groupMu.Lock()
	defer groupMu.Unlock()
	if err := checkOrgMembers(ctx, members); err != nil {
		return err
	}
	dbUserGroup, err := repository.UserGroupRepository.FindById(ctx, userGroupId)
	if err != nil {
		return err
	}
	old, err := repository.UserGroupMemberRepository.FindUserIdsByUserGroupId(ctx, userGroupId)
	if err != nil {
		return err
	}
	if !sameMembers(old, members) {
		if err := checkMfaGroup(actorId, &dbUserGroup); err != nil {
			return err
		}
	}
	if dbUserGroup.Name != name {
		// 修改了名称
		exist, err := repository.UserGroupRepository.ExistByName(ctx, name)
		if err != nil {
			return err
		}

		if exist {
			return nt.ErrNameAlreadyUsed
		}
	}

	return service.Transaction(ctx, func(c context.Context) error {
		userGroup := model.UserGroup{
			ID:   userGroupId,
			Name: name,
		}
		if err := repository.UserGroupRepository.Update(c, &userGroup); err != nil {
			return err
		}
		if err := repository.UserGroupMemberRepository.DeleteByUserGroupId(c, userGroupId); err != nil {
			return err
		}
		if len(members) > 0 {
			for _, member := range members {
				userGroupMember := model.UserGroupMember{
					ID:          utils.Sign([]string{userGroupId, member}),
					UserId:      member,
					UserGroupId: userGroupId,
				}
				if err := repository.UserGroupMemberRepository.Create(c, &userGroupMember); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func sameMembers(a, b []string) bool {
	a, b = slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b))
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

// groupAssetIds 用户组被授权的资产
func (service userGroupService) groupAssetIds(ctx context.Context, userGroupId string) []string {
	items, err := repository.AuthorisedRepository.FindByUserGroupId(ctx, userGroupId)
	if err != nil {
		return nil
	}
	ids, _ := AuthorisedService.GrantedAssetIds(ctx, items, false)
	return ids
}

// DeleteById 删除用户组；成员因此失去授权的在线会话随之断开
func (service userGroupService) DeleteById(ctx context.Context, actorId, userGroupId string) error {
	assetIds := service.groupAssetIds(ctx, userGroupId)
	if err := service.deleteById(ctx, actorId, userGroupId); err != nil {
		return err
	}
	for _, assetId := range assetIds {
		SessionService.CloseUnauthorisedSessions(assetId)
	}
	return nil
}

// Update 修改用户组；被移出的成员因此失去授权的在线会话随之断开
func (service userGroupService) Update(ctx context.Context, actorId, userGroupId string, name string, members []string) error {
	if err := service.update(ctx, actorId, userGroupId, name, members); err != nil {
		return err
	}
	for _, assetId := range service.groupAssetIds(ctx, userGroupId) {
		SessionService.CloseUnauthorisedSessions(assetId)
	}
	return nil
}

// checkOrgMembers 用户组成员、被授权的用户必须是当前组织的成员（或系统级用户）
func checkOrgMembers(ctx context.Context, userIds []string) error {
	org := orgctx.OrgID(ctx)
	for _, id := range userIds {
		if !OrgService.canActIn(ctx, org, id) {
			return fmt.Errorf("%w：%s", ErrOrgForbidden, id)
		}
	}
	return nil
}
