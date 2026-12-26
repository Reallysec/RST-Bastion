// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// OperationLog 操作日志：登录用户发起的每个修改类请求（增删改、执行、授权等）。只追加，不提供删除接口。
type OperationLog struct {
	ID       string          `gorm:"primary_key,type:varchar(36)" json:"id"`
	OrgId    string          `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	UserId   string          `gorm:"index,type:varchar(36)" json:"userId"`
	Username string          `gorm:"index,type:varchar(200)" json:"username"`
	Nickname string          `gorm:"type:varchar(500)" json:"nickname"`
	ClientIP string          `gorm:"type:varchar(200)" json:"clientIp"`
	Method   string          `gorm:"type:varchar(10)" json:"method"`
	Path     string          `gorm:"type:varchar(500)" json:"path"` // 路由模板，例如 /assets/:id
	URI      string          `gorm:"type:varchar(1000)" json:"uri"` // 实际请求地址
	Action   string          `gorm:"type:varchar(500)" json:"action"`
	Params   string          `gorm:"type:text" json:"params"` // 请求参数，密码等敏感字段已脱敏
	Success  bool            `json:"success"`
	Message  string          `gorm:"type:varchar(1000)" json:"message"`
	Created  common.JsonTime `gorm:"index" json:"created"`
}

func (m OperationLog) TableName() string {
	return "operation_logs"
}
