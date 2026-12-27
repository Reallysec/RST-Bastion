// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// AuditReport 合规报表（专业版 compliance_reports）。Content 是生成时的统计结果（JSON），
// 原始日志到期清理后仍可查看
type AuditReport struct {
	ID      string          `gorm:"primaryKey;type:varchar(36)" json:"id"`
	OrgId   string          `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	From    string          `gorm:"column:from_date;type:varchar(10)" json:"from"`
	To      string          `gorm:"column:to_date;type:varchar(10)" json:"to"` // 含当天
	Trigger string          `gorm:"column:trigger_by;type:varchar(20)" json:"trigger"`
	Creator string          `gorm:"type:varchar(200)" json:"creator"` // 生成人用户名，自动生成时为空
	Alerts  int             `json:"alerts"`                           // 需要处理的项数
	Content string          `gorm:"size:16777215" json:"-"`           // MySQL 的 text 只有 64 KB，明细多时放不下
	Created common.JsonTime `gorm:"index" json:"created"`
}

// 报表的生成方式
const (
	ReportManual   = "manual"
	ReportSchedule = "schedule"
)

func (AuditReport) TableName() string {
	return "audit_reports"
}
