// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"
	"time"

	"next-terminal/server/model"

	"gorm.io/gorm"
)

var PasswordChangeLogRepository = new(passwordChangeLogRepository)

type passwordChangeLogRepository struct {
	baseRepository
}

// PasswordChangeLogQuery 改密日志筛选条件，零值表示不限
type PasswordChangeLogQuery struct {
	Category string
	Action   string
	Keyword  string // 匹配目标、账号或操作人
	Success  string // "true" / "false"
	From     time.Time
	To       time.Time
}

func (r passwordChangeLogRepository) Create(c context.Context, o *model.PasswordChangeLog) error {
	if err := r.GetDB(c).Create(o).Error; err != nil {
		return err
	}
	AuditOutboxRepository.Add(c, AuditPassword, o.ID, o.Created, map[string]interface{}{"category": o.Category, "action": o.Action, "targetId": o.TargetId,
		"targetName": o.TargetName, "account": o.AccountName, "fields": o.Fields, "userId": o.OperatorId, "username": o.OperatorName,
		"clientIp": o.ClientIP, "success": o.Success, "reason": o.Reason})
	return nil
}

func (r passwordChangeLogRepository) filter(db *gorm.DB, q PasswordChangeLogQuery) *gorm.DB {
	if q.Category != "" {
		db = db.Where("category = ?", q.Category)
	}
	if q.Action != "" {
		db = db.Where("action = ?", q.Action)
	}
	if q.Keyword != "" {
		k := "%" + likeEscaper.Replace(q.Keyword) + "%"
		db = db.Where("target_name like ? escape '!' or account_name like ? escape '!' or operator_name like ? escape '!'", k, k, k)
	}
	switch q.Success {
	case "true":
		db = db.Where("success = ?", true)
	case "false":
		db = db.Where("success = ?", false)
	}
	if !q.From.IsZero() {
		db = db.Where("created >= ?", q.From)
	}
	if !q.To.IsZero() {
		db = db.Where("created < ?", q.To)
	}
	return db
}

func (r passwordChangeLogRepository) Find(c context.Context, pageIndex, pageSize int, q PasswordChangeLogQuery) (o []model.PasswordChangeLog, total int64, err error) {
	m := model.PasswordChangeLog{}
	if err = r.filter(r.GetDB(c).Table(m.TableName()), q).Count(&total).Error; err != nil {
		return nil, 0, err
	}
	err = r.filter(r.GetDB(c).Table(m.TableName()), q).Order("created desc").Offset((pageIndex - 1) * pageSize).Limit(pageSize).Find(&o).Error
	if o == nil {
		o = make([]model.PasswordChangeLog, 0)
	}
	return
}

// FindForExport 按条件导出，最多 limit 条（最新的在前）
func (r passwordChangeLogRepository) FindForExport(c context.Context, q PasswordChangeLogQuery, limit int) (o []model.PasswordChangeLog, err error) {
	err = r.filter(r.GetDB(c).Table((&model.PasswordChangeLog{}).TableName()), q).Order("created desc").Limit(limit).Find(&o).Error
	return
}
