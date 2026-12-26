// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"

	"next-terminal/server/model"
)

var PasswordHistoryRepository = new(passwordHistoryRepository)

type passwordHistoryRepository struct {
	baseRepository
}

func (r passwordHistoryRepository) Create(c context.Context, o *model.PasswordHistory) error {
	return r.GetDB(c).Create(o).Error
}

func (r passwordHistoryRepository) FindRecent(c context.Context, userId string, n int) (o []model.PasswordHistory, err error) {
	err = r.GetDB(c).Where("user_id = ?", userId).Order("created desc").Limit(n).Find(&o).Error
	return
}

// Prune 只保留最近 keep 条
func (r passwordHistoryRepository) Prune(c context.Context, userId string, keep int) error {
	var stale []string
	if err := r.GetDB(c).Model(&model.PasswordHistory{}).Where("user_id = ?", userId).Order("created desc").Offset(keep).Limit(1000).Pluck("id", &stale).Error; err != nil {
		return err
	}
	if len(stale) == 0 {
		return nil
	}
	return r.GetDB(c).Where("id in ?", stale).Delete(&model.PasswordHistory{}).Error
}

func (r passwordHistoryRepository) DeleteByUserId(c context.Context, userId string) error {
	return r.GetDB(c).Where("user_id = ?", userId).Delete(&model.PasswordHistory{}).Error
}
