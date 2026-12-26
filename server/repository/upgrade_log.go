// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"

	"next-terminal/server/model"
)

var UpgradeLogRepository = new(upgradeLogRepository)

type upgradeLogRepository struct {
	baseRepository
}

func (r upgradeLogRepository) Create(c context.Context, m *model.UpgradeLog) error {
	return r.GetDB(c).Create(m).Error
}

// Recent 最近的 limit 条指定操作的记录，新的在前
func (r upgradeLogRepository) Recent(c context.Context, limit int, actions ...string) (o []model.UpgradeLog, err error) {
	err = r.GetDB(c).Where("action in ?", actions).Order("created desc").Limit(limit).Find(&o).Error
	return
}

// FindStart 升级任务的发起记录，没有时返回空记录
func (r upgradeLogRepository) FindStart(c context.Context, jobId string) (o model.UpgradeLog, err error) {
	err = r.GetDB(c).Where("action = ? and job_id = ?", "start", jobId).Limit(1).Find(&o).Error
	return
}

// PendingVersions 还没有人确认的版本变化，旧的在前
func (r upgradeLogRepository) PendingVersions(c context.Context) (o []model.UpgradeLog, err error) {
	err = r.GetDB(c).Where("action = ? and result = ?", "version", "pending").Order("created asc").Find(&o).Error
	return
}

// AckVersions 确认全部版本变化
func (r upgradeLogRepository) AckVersions(c context.Context) error {
	return r.GetDB(c).Model(&model.UpgradeLog{}).Where("action = ? and result = ?", "version", "pending").Update("result", "ok").Error
}
