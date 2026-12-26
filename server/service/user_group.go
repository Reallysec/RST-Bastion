// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"fmt"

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

func (service userGroupService) deleteById(ctx context.Context, userGroupId string) error {
	// 先在当前组织内确认用户组存在：成员关系是子表，不按组织过滤
	if _, err := repository.UserGroupRepository.FindById(ctx, userGroupId); err != nil {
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

func (service userGroupService) update(ctx context.Context, userGroupId string, name string, members []string) (err error) {
	if err := checkOrgMembers(ctx, members); err != nil {
		return err
	}
	dbUserGroup, err := repository.UserGroupRepository.FindById(ctx, userGroupId)
	if err != nil {
		return err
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
func (service userGroupService) DeleteById(ctx context.Context, userGroupId string) error {
	assetIds := service.groupAssetIds(ctx, userGroupId)
	if err := service.deleteById(ctx, userGroupId); err != nil {
		return err
	}
	for _, assetId := range assetIds {
		SessionService.CloseUnauthorisedSessions(assetId)
	}
	return nil
}

// Update 修改用户组；被移出的成员因此失去授权的在线会话随之断开
func (service userGroupService) Update(ctx context.Context, userGroupId string, name string, members []string) error {
	if err := service.update(ctx, userGroupId, name, members); err != nil {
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
		if !OrgService.CanActIn(org, id) {
			return fmt.Errorf("%w：%s", ErrOrgForbidden, id)
		}
	}
	return nil
}
