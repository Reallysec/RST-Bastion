// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"

	"next-terminal/server/model"
	"next-terminal/server/repository"
)

// FindMyAssetByName 按名称、协议查找授权给该用户的资产。
// 资产名称不唯一，必须限定在已授权的资产里查，否则可能取到同名但未授权的那个。
func (s *workerService) FindMyAssetByName(ctx context.Context, name, protocol, userId string) (model.Asset, error) {
	ids, err := s.getAssetIdListByUserId(ctx, userId)
	if err != nil {
		return model.Asset{}, err
	}
	assets, err := repository.AssetRepository.FindByNameAndProtocolAndIds(ctx, name, protocol, ids)
	if err != nil {
		return model.Asset{}, err
	}
	for _, asset := range assets {
		// MySQL 默认的排序规则比较时不区分大小写，这里再精确比较一次
		if asset.Name == name {
			return asset, nil
		}
	}
	return model.Asset{}, errors.New("资产不存在")
}
