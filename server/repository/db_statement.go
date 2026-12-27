// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"
	"strings"

	"next-terminal/server/model"

	"gorm.io/gorm"
)

var DbStatementRepository = new(dbStatementRepository)

type dbStatementRepository struct {
	baseRepository
}

// Create 保存语句并累加会话的命令数
func (r dbStatementRepository) Create(c context.Context, m *model.DbStatement) error {
	err := r.GetDB(c).Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(m).Error; err != nil {
			return err
		}
		return tx.Model(&model.Session{}).Where("id = ?", m.SessionId).
			UpdateColumn("command_count", gorm.Expr("command_count + 1")).Error
	})
	if err != nil {
		return err
	}
	AuditOutboxRepository.Add(c, AuditSQL, m.ID, m.Created, map[string]interface{}{"orgId": m.OrgId, "sessionId": m.SessionId, "userId": m.UserId,
		"assetId": m.AssetId, "account": m.Username, "protocol": m.Protocol, "source": m.Source, "database": m.Database, "statement": m.Statement,
		"digest": m.Digest, "blocked": m.Blocked, "review": m.Review, "rows": m.Rows, "durationMs": m.DurationMs, "error": m.Error})
	return nil
}

func (r dbStatementRepository) DeleteBySessionId(c context.Context, sessionId string) error {
	return r.GetDB(c).Where("session_id = ?", sessionId).Delete(model.DbStatement{}).Error
}

// DbStatementQuery 列表筛选条件
type DbStatementQuery struct {
	PageIndex, PageSize int
	SessionId           string
	UserId              string
	AssetId             string
	Protocol            string
	Keyword             string
	// blocked：只看被拦截的；error：只看执行出错的
	Status string
	Order  string
}

func (r dbStatementRepository) Find(c context.Context, q DbStatementQuery) (o []model.DbStatementForPage, total int64, err error) {
	db := r.GetDB(c).Table("db_statements").
		Joins("left join sessions on db_statements.session_id = sessions.id").
		Joins("left join assets on db_statements.asset_id = assets.id").
		Joins("left join users on db_statements.user_id = users.id")
	if q.SessionId != "" {
		db = db.Where("db_statements.session_id = ?", q.SessionId)
	}
	if q.UserId != "" {
		db = db.Where("db_statements.user_id = ?", q.UserId)
	}
	if q.AssetId != "" {
		db = db.Where("db_statements.asset_id = ?", q.AssetId)
	}
	if q.Protocol != "" {
		db = db.Where("db_statements.protocol = ?", q.Protocol)
	}
	switch q.Status {
	case "blocked":
		db = db.Where("db_statements.blocked = ?", true)
	case "error":
		db = db.Where("db_statements.error <> ''")
	}
	if q.Keyword != "" {
		// 转义符用 !：反斜杠在 MySQL 字符串里本身就是转义符
		escaped := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(q.Keyword)
		db = db.Where("db_statements.statement like ? escape '!'", "%"+escaped+"%")
	}
	if err = db.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	direction := "desc"
	if q.Order == "ascend" {
		direction = "asc"
	}
	if q.PageIndex < 1 {
		q.PageIndex = 1
	}
	if q.PageSize < 1 || q.PageSize > 1000 {
		q.PageSize = 10
	}
	err = db.Select("db_statements.*, assets.name as asset_name, users.nickname as user_name, sessions.client_ip as client_ip").
		Order("db_statements.created " + direction + ", db_statements.seq " + direction).
		Offset((q.PageIndex - 1) * q.PageSize).Limit(q.PageSize).Find(&o).Error
	if o == nil {
		o = make([]model.DbStatementForPage, 0)
	}
	return
}
