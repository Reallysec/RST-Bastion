// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"

	"next-terminal/server/model"
)

var NotificationRepository = new(notificationRepository)

type notificationRepository struct {
	baseRepository
}

func (r notificationRepository) CreateInBatches(c context.Context, items []model.Notification) error {
	return r.GetDB(c).CreateInBatches(items, 100).Error
}

func (r notificationRepository) Find(c context.Context, userId string, pageIndex, pageSize int, unreadOnly bool) (o []model.Notification, total int64, err error) {
	db := r.GetDB(c).Model(&model.Notification{}).Where("user_id = ?", userId)
	if unreadOnly {
		db = db.Where("is_read = ?", false)
	}
	if err = db.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	if pageIndex < 1 {
		pageIndex = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}
	err = db.Order("created desc").Offset((pageIndex - 1) * pageSize).Limit(pageSize).Find(&o).Error
	if o == nil {
		o = make([]model.Notification, 0)
	}
	return
}

func (r notificationRepository) CountUnread(c context.Context, userId string) (n int64, err error) {
	err = r.GetDB(c).Model(&model.Notification{}).Where("user_id = ? and is_read = ?", userId, false).Count(&n).Error
	return
}

// MarkRead ids 为空时全部标记已读；只改该用户自己的通知
func (r notificationRepository) MarkRead(c context.Context, userId string, ids []string) error {
	db := r.GetDB(c).Model(&model.Notification{}).Where("user_id = ?", userId)
	if len(ids) > 0 {
		db = db.Where("id in ?", ids)
	}
	return db.Update("is_read", true).Error
}

func (r notificationRepository) DeleteByUserId(c context.Context, userId string) error {
	return r.GetDB(c).Where("user_id = ?", userId).Delete(&model.Notification{}).Error
}

// DeleteBefore 清理早于某时间的通知
func (r notificationRepository) DeleteBefore(c context.Context, before interface{}) error {
	return r.GetDB(c).Where("created < ?", before).Delete(&model.Notification{}).Error
}
