// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import (
	"next-terminal/server/common"
)

// Organization 组织（多组织，企业版 multi_org）。取代原来没有隔离作用的 tenants
type Organization struct {
	ID          string          `gorm:"primaryKey;type:varchar(36)" json:"id"`
	Name        string          `gorm:"type:varchar(500)" json:"name"`
	Description string          `gorm:"type:varchar(1000)" json:"description"`
	Created     common.JsonTime `json:"created"`
}

func (r *Organization) TableName() string {
	return "organizations"
}

// OrgMember 组织成员。用户是全局的，通过成员关系加入一个或多个组织
type OrgMember struct {
	ID      string          `gorm:"primaryKey;type:varchar(80)" json:"id"`
	OrgId   string          `gorm:"type:varchar(36);uniqueIndex:idx_org_member,priority:1" json:"orgId"`
	UserId  string          `gorm:"type:varchar(36);uniqueIndex:idx_org_member,priority:2;index" json:"userId"`
	Created common.JsonTime `json:"created"`
}

func (r *OrgMember) TableName() string {
	return "org_members"
}

// OrgMemberID 成员关系的确定性主键，重复加入时幂等
func OrgMemberID(orgId, userId string) string {
	return orgId + ":" + userId
}

// OrgScopedTables 按组织隔离的表（每张表都有 org_id 列），由 orgctx 插件强制过滤。
// 新增按组织隔离的表时登记在这里，并在 docs/MULTI_ORG.md 1.2 中补充
var OrgScopedTables = []string{
	"assets", "asset_accounts", "asset_nodes", "credentials", "access_gateways", "strategies",
	"command_filters", "authorised", "user_groups", "commands",
	"sessions", "session_commands", "session_shares", "db_statements",
	"jobs", "ops_files", "playbooks", "ops_runs",
	"account_templates", "account_change_records", "discovered_accounts",
	"tickets", "approval_rules", "operation_logs", "audit_reports",
}
