// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// Notification 站内通知
type Notification struct {
	ID      string `gorm:"primaryKey;type:varchar(36)" json:"id"`
	UserId  string `gorm:"type:varchar(36);index" json:"userId"`
	Event   string `gorm:"type:varchar(50)" json:"event"`
	Title   string `gorm:"type:varchar(500)" json:"title"`
	Content string `gorm:"type:text" json:"content"`
	Link    string `gorm:"type:varchar(500)" json:"link"`
	// read 是 MySQL 保留字，列名用 is_read
	Read    bool            `gorm:"column:is_read;index;default:false" json:"read"`
	Created common.JsonTime `gorm:"index" json:"created"`
}

func (Notification) TableName() string {
	return "notifications"
}
