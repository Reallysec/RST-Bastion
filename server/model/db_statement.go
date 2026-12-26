// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// DbStatement 数据库会话中执行的语句（网页 SQL 客户端与原生客户端代理都会记录）
type DbStatement struct {
	ID        string `gorm:"primaryKey;type:varchar(36)" json:"id"`
	OrgId     string `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	SessionId string `gorm:"type:varchar(36);index" json:"sessionId"`
	UserId    string `gorm:"type:varchar(36);index" json:"userId"`
	AssetId   string `gorm:"type:varchar(36);index" json:"assetId"`
	AccountId string `gorm:"type:varchar(36)" json:"accountId"`
	// 登录数据库使用的账号
	Username string `gorm:"type:varchar(200)" json:"username"`
	Protocol string `gorm:"type:varchar(20)" json:"protocol"`
	// web：网页客户端；native：原生客户端经代理
	Source   string `gorm:"type:varchar(10)" json:"source"`
	Database string `gorm:"type:varchar(200)" json:"database"`
	// 语句原文；超长时保留开头与结尾，中间以省略标记代替
	Statement string `gorm:"type:text" json:"statement"`
	Truncated bool   `json:"truncated"`
	// 语句全文的 SHA-256（十六进制），截断后仍可与其他来源的语句比对
	Digest string `gorm:"type:varchar(64)" json:"digest"`
	// 命令过滤规则的处理结果：空为未命中规则，allow / reject，以及审批、告警等其他动作
	Action  string `gorm:"type:varchar(20)" json:"action"`
	Blocked bool   `json:"blocked"`
	// 命中复核规则时的复核结果：approved、rejected、timeout、canceled
	Review string `gorm:"type:varchar(20)" json:"review"`
	// 返回或影响的行数，-1 为不适用
	Rows       int64  `json:"rows"`
	DurationMs int64  `json:"durationMs"`
	Error      string `gorm:"type:varchar(1000)" json:"error"`
	// 会话内的序号：同一秒内的多条语句按它排序
	Seq     int64           `json:"seq"`
	Created common.JsonTime `gorm:"index" json:"created"`
}

func (m DbStatement) TableName() string {
	return "db_statements"
}

// DbStatementForPage 列表项，附带用户、资产名称与客户端地址
type DbStatementForPage struct {
	DbStatement
	UserName  string `json:"userName"`
	AssetName string `json:"assetName"`
	ClientIP  string `json:"clientIp"`
}
