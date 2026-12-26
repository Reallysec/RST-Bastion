// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// SessionCommand SSH 会话中执行的命令
type SessionCommand struct {
	ID        string `gorm:"primary_key,type:varchar(36)" json:"id"`
	OrgId     string `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	SessionId string `gorm:"index,type:varchar(36)" json:"sessionId"`
	UserId    string `gorm:"index,type:varchar(36)" json:"userId"`
	AssetId   string `gorm:"index,type:varchar(36)" json:"assetId"`
	Command   string `gorm:"type:text" json:"command"`
	// 被命令过滤规则拦截、未执行
	Blocked bool `json:"blocked"`
	// 复核与告警的结果：alert 告警放行 / approved 复核通过 / rejected 复核驳回 / timeout 复核超时 / canceled 用户取消
	Review  string          `gorm:"type:varchar(20)" json:"review"`
	Created common.JsonTime `gorm:"index" json:"created"`
}

func (s SessionCommand) TableName() string {
	return "session_commands"
}
