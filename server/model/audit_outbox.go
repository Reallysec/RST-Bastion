// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// AuditOutbox 等待外发到日志服务器的审计记录：与原日志在同一次写入里产生，发送成功后删除。
// Payload 是记录内容的 JSON；用户、资产名称在发送时补上
type AuditOutbox struct {
	ID      int64           `gorm:"primaryKey;autoIncrement"`
	Kind    string          `gorm:"type:varchar(20)"`
	Payload string          `gorm:"type:text"`
	Created common.JsonTime `gorm:"index"`
}

func (AuditOutbox) TableName() string {
	return "audit_outbox"
}
