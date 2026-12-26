// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

var WorkerService = &workerService{}

type workerService struct {
}

func (s *workerService) FindMyAssetPaging(ctx context.Context, pageIndex, pageSize int, name, protocol, tags string, userId string, order, field string) (o []model.AssetForPage, total int64, err error) {
	assetIdList, err := s.getAssetIdListByUserId(ctx, userId)
	if err != nil {
		return nil, 0, err
	}

	items, total, err := repository.AssetRepository.FindMyAssets(ctx, pageIndex, pageSize, name, protocol, tags, assetIdList, order, field)
	if err != nil {
		return nil, 0, err
	}

	return items, total, nil
}

func (s *workerService) FindMyAsset(ctx context.Context, name, protocol, tags string, userId string, order, field string) (o []model.AssetForPage, err error) {
	assetIdList, err := s.getAssetIdListByUserId(ctx, userId)
	if err != nil {
		return nil, err
	}

	items, _, err := repository.AssetRepository.FindMyAssets(ctx, 1, 1000, name, protocol, tags, assetIdList, order, field)
	if err != nil {
		return nil, err
	}

	return items, nil
}

func (s *workerService) FindMyAssetTags(ctx context.Context, userId string) ([]string, error) {
	assetIdList, err := s.getAssetIdListByUserId(ctx, userId)
	if err != nil {
		return nil, err
	}
	tags, err := repository.AssetRepository.FindMyAssetTags(ctx, assetIdList)
	return tags, err
}

func (s *workerService) getAssetIdListByUserId(ctx context.Context, userId string) ([]string, error) {
	grants, err := repository.AuthorisedRepository.FindByUserId(ctx, userId)
	if err != nil {
		return nil, err
	}
	userGroupIds, err := repository.UserGroupMemberRepository.FindUserGroupIdsByUserId(ctx, userId)
	if err != nil {
		return nil, err
	}
	byGroup, err := repository.AuthorisedRepository.FindByUserGroupIdIn(ctx, userGroupIds)
	if err != nil {
		return nil, err
	}
	// 不在有效期内的授权不显示对应资产；节点授权展开为节点及子节点下的资产
	return AuthorisedService.GrantedAssetIds(ctx, append(grants, byGroup...), true)
}

func (s *workerService) CheckPermission(ctx context.Context, assetId, userId string) (bool, error) {
	assetIdList, err := s.getAssetIdListByUserId(ctx, userId)
	if err != nil {
		return false, err
	}
	return utils.Contains(assetIdList, assetId), nil
}
