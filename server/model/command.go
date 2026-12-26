// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import (
	"next-terminal/server/common"
)

type Command struct {
	ID      string          `gorm:"primary_key,type:varchar(36)" json:"id"`
	OrgId   string          `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	Name    string          `gorm:"type:varchar(500)" json:"name"`
	Content string          `json:"content"`
	Created common.JsonTime `json:"created"`
	Owner   string          `gorm:"index,type:varchar(36)" json:"owner"`
}

type CommandForPage struct {
	ID        string          `gorm:"primary_key" json:"id"`
	Name      string          `json:"name"`
	Content   string          `json:"content"`
	Created   common.JsonTime `json:"created"`
	Owner     string          `json:"owner"`
	OwnerName string          `json:"ownerName"`
}

func (r *Command) TableName() string {
	return "commands"
}
