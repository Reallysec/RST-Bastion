// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"

	"next-terminal/server/common"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

var StorageLogService = new(storageLogService)

type storageLogService struct {
	baseService
}

func (s storageLogService) Save(ctx context.Context, assetId, sessionId, userId, action, filename string) error {
	storageLog := &model.StorageLog{
		ID:        utils.UUID(),
		AssetId:   assetId,
		SessionId: sessionId,
		UserId:    userId,
		Action:    action,
		FileName:  filename,
		Created:   common.NowJsonTime(),
	}
	return repository.StorageLogRepository.Create(ctx, storageLog)
}
