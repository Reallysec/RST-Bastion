// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// PasswordHistory 用户历史密码（bcrypt 摘要），用于「不得与最近几次密码相同」
type PasswordHistory struct {
	ID       string          `gorm:"primary_key,type:varchar(36)" json:"id"`
	UserId   string          `gorm:"index,type:varchar(36)" json:"userId"`
	Password string          `gorm:"type:varchar(500)" json:"-"`
	Created  common.JsonTime `gorm:"index" json:"created"`
}

func (m PasswordHistory) TableName() string {
	return "password_histories"
}
