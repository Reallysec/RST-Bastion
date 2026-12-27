// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"
	"strings"

	"next-terminal/server/dto"
	"next-terminal/server/model"

	"gorm.io/gorm"
)

var SessionCommandRepository = new(sessionCommandRepository)

type sessionCommandRepository struct {
	baseRepository
}

// Create 保存命令并累加会话的命令数
func (r sessionCommandRepository) Create(c context.Context, m *model.SessionCommand) error {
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
	AuditOutboxRepository.Add(c, AuditCommand, m.ID, m.Created, map[string]interface{}{"orgId": m.OrgId, "sessionId": m.SessionId, "userId": m.UserId,
		"assetId": m.AssetId, "command": m.Command, "blocked": m.Blocked, "review": m.Review})
	return nil
}

func (r sessionCommandRepository) DeleteBySessionId(c context.Context, sessionId string) error {
	return r.GetDB(c).Where("session_id = ?", sessionId).Delete(model.SessionCommand{}).Error
}

func (r sessionCommandRepository) Find(c context.Context, pageIndex, pageSize int, sessionId, userId, assetId, keyword, order string) (o []dto.SessionCommandForPage, total int64, err error) {
	db := r.GetDB(c).Table("session_commands").
		Joins("left join sessions on session_commands.session_id = sessions.id").
		Joins("left join assets on session_commands.asset_id = assets.id").
		Joins("left join users on session_commands.user_id = users.id")

	if sessionId != "" {
		db = db.Where("session_commands.session_id = ?", sessionId)
	}
	if userId != "" {
		db = db.Where("session_commands.user_id = ?", userId)
	}
	if assetId != "" {
		db = db.Where("session_commands.asset_id = ?", assetId)
	}
	if keyword != "" {
		// 转义符用 !：反斜杠在 MySQL 字符串里本身就是转义符
		escaped := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(keyword)
		db = db.Where("session_commands.command like ? escape '!'", "%"+escaped+"%")
	}

	if err = db.Count(&total).Error; err != nil {
		return nil, 0, err
	}

	direction := "desc"
	if order == "ascend" {
		direction = "asc"
	}
	if pageIndex < 1 {
		pageIndex = 1
	}
	if pageSize < 1 || pageSize > 1000 {
		pageSize = 10
	}
	err = db.Select("session_commands.*, assets.name as asset_name, users.nickname as user_name, sessions.username as username, sessions.client_ip as client_ip").
		Order("session_commands.created " + direction).
		Offset((pageIndex - 1) * pageSize).Limit(pageSize).Find(&o).Error
	if o == nil {
		o = make([]dto.SessionCommandForPage, 0)
	}
	return
}
