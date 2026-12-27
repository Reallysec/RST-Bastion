// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"
	"time"

	"next-terminal/server/model"

	"gorm.io/gorm"
)

var OperationLogRepository = new(operationLogRepository)

type operationLogRepository struct {
	baseRepository
}

// OperationLogQuery 操作日志筛选条件，零值表示不限
type OperationLogQuery struct {
	Username string
	ClientIP string
	Keyword  string // 匹配操作名称或请求地址
	Success  string // "true" / "false"
	From     time.Time
	To       time.Time
}

func (r operationLogRepository) Create(c context.Context, o *model.OperationLog) error {
	if err := r.GetDB(c).Create(o).Error; err != nil {
		return err
	}
	AuditOutboxRepository.Add(c, AuditOperation, o.ID, o.Created, map[string]interface{}{"orgId": o.OrgId, "userId": o.UserId, "username": o.Username,
		"clientIp": o.ClientIP, "method": o.Method, "uri": o.URI, "action": o.Action, "params": o.Params, "success": o.Success, "message": o.Message})
	return nil
}

func (r operationLogRepository) filter(db *gorm.DB, q OperationLogQuery) *gorm.DB {
	if q.Username != "" {
		db = db.Where("username like ? or nickname like ?", "%"+q.Username+"%", "%"+q.Username+"%")
	}
	if q.ClientIP != "" {
		db = db.Where("client_ip like ?", "%"+q.ClientIP+"%")
	}
	if q.Keyword != "" {
		db = db.Where("action like ? or uri like ?", "%"+q.Keyword+"%", "%"+q.Keyword+"%")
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

func (r operationLogRepository) Find(c context.Context, pageIndex, pageSize int, q OperationLogQuery) (o []model.OperationLog, total int64, err error) {
	m := model.OperationLog{}
	if err = r.filter(r.GetDB(c).Table(m.TableName()), q).Count(&total).Error; err != nil {
		return nil, 0, err
	}
	err = r.filter(r.GetDB(c).Table(m.TableName()), q).Order("created desc").Offset((pageIndex - 1) * pageSize).Limit(pageSize).Find(&o).Error
	if o == nil {
		o = make([]model.OperationLog, 0)
	}
	return
}

// FindForExport 按条件导出，最多 limit 条（最新的在前）
func (r operationLogRepository) FindForExport(c context.Context, q OperationLogQuery, limit int) (o []model.OperationLog, err error) {
	err = r.filter(r.GetDB(c).Table(model.OperationLog{}.TableName()), q).Order("created desc").Limit(limit).Find(&o).Error
	return
}
