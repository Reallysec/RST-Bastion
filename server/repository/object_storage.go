// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/model"

	"gorm.io/gorm/clause"
)

var ObjectStorageRepository = new(objectStorageRepository)

type objectStorageRepository struct {
	baseRepository
}

// FindConfig 读取对象存储配置；未配置时返回 gorm.ErrRecordNotFound
func (r objectStorageRepository) FindConfig(c context.Context) (o model.ObjectStorageConfig, err error) {
	err = r.GetDB(c).Where("id = ?", model.ObjectStorageID).First(&o).Error
	return
}

func (r objectStorageRepository) SaveConfig(c context.Context, o *model.ObjectStorageConfig) error {
	o.ID = model.ObjectStorageID
	return r.GetDB(c).Save(o).Error
}

func (r objectStorageRepository) FindObject(c context.Context, sessionId string) (o model.RecordingObject, err error) {
	err = r.GetDB(c).Where("session_id = ?", sessionId).First(&o).Error
	return
}

// FindObjects 按会话 ID 批量读取（列表页判断是否有录像）
func (r objectStorageRepository) FindObjects(c context.Context, sessionIds []string) (o []model.RecordingObject, err error) {
	if len(sessionIds) == 0 {
		return nil, nil
	}
	err = r.GetDB(c).Where("session_id in ?", sessionIds).Find(&o).Error
	return
}

// Enqueue 登记等待上传；已有记录（已上传、上传中或等待删除）时不覆盖
func (r objectStorageRepository) Enqueue(c context.Context, sessionId string, notBefore time.Time) (bool, error) {
	o := model.RecordingObject{
		SessionId:   sessionId,
		Status:      model.RecordingPending,
		NextAttempt: common.NewJsonTime(notBefore),
		Created:     common.NowJsonTime(),
	}
	res := r.GetDB(c).Clauses(clause.OnConflict{DoNothing: true}).Create(&o)
	return res.RowsAffected > 0, res.Error
}

// FindDue 到了重试时间的待上传、待删除记录
func (r objectStorageRepository) FindDue(c context.Context, now time.Time, limit int) (o []model.RecordingObject, err error) {
	err = r.GetDB(c).Where("status in ? and next_attempt <= ?", []string{model.RecordingPending, model.RecordingDeleting}, common.NewJsonTime(now)).
		Order("next_attempt asc").Limit(limit).Find(&o).Error
	return
}

func (r objectStorageRepository) UpdateObject(c context.Context, sessionId string, values map[string]interface{}) error {
	return r.GetDB(c).Model(&model.RecordingObject{}).Where("session_id = ?", sessionId).Updates(values).Error
}

func (r objectStorageRepository) DeleteObject(c context.Context, sessionId string) error {
	return r.GetDB(c).Where("session_id = ?", sessionId).Delete(&model.RecordingObject{}).Error
}

// CountStoredAt 存放在 endpoint 上（已上传或等待删除）的录像数量
func (r objectStorageRepository) CountStoredAt(c context.Context, endpoint string) (n int64, err error) {
	err = r.GetDB(c).Model(&model.RecordingObject{}).
		Where("status in ? AND (endpoint = ? OR endpoint = '')", []string{model.RecordingUploaded, model.RecordingDeleting}, endpoint).Count(&n).Error
	return
}

// RetryFailed 把重试次数用尽的记录重新排队
func (r objectStorageRepository) RetryFailed(c context.Context) (int64, error) {
	res := r.GetDB(c).Model(&model.RecordingObject{}).Where("status = ?", model.RecordingFailed).
		Updates(map[string]interface{}{"status": model.RecordingPending, "attempts": 0, "next_attempt": common.NowJsonTime()})
	return res.RowsAffected, res.Error
}

// CountByStatus 各状态的数量
func (r objectStorageRepository) CountByStatus(c context.Context) (map[string]int64, error) {
	var rows []struct {
		Status string
		N      int64
	}
	if err := r.GetDB(c).Model(&model.RecordingObject{}).Select("status, count(*) as n").Group("status").Scan(&rows).Error; err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, row := range rows {
		out[row.Status] = row.N
	}
	return out, nil
}

// RecentFailures 最近的上传失败
func (r objectStorageRepository) RecentFailures(c context.Context, limit int) (o []model.RecordingObject, err error) {
	err = r.GetDB(c).Where("last_error <> '' and status in ?", []string{model.RecordingPending, model.RecordingFailed}).
		Order("next_attempt desc").Limit(limit).Find(&o).Error
	return
}

// FindUnqueuedRecordings 已结束、有录像、还没有上传记录的会话
func (r objectStorageRepository) FindUnqueuedRecordings(c context.Context) (o []model.Session, err error) {
	err = r.GetDB(c).Select("id, mode, recording, connected_time").
		Where("status = ? and recording <> '' and recording <> '-'", "disconnected").
		Where("id not in (?)", r.GetDB(c).Model(&model.RecordingObject{}).Select("session_id")).
		Find(&o).Error
	return
}
