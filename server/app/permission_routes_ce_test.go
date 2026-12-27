// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

//go:build !ee

package app

// 菜单在两个版本里相同（角色按菜单 ID 授权，换版本时不能丢），其中这些接口只有企业版提供
var enterpriseOnly = map[string]bool{
	"POST /license":                    true,
	"GET /license/fingerprint-request": true,
	"POST /license/sync":               true,
	// 文件分发与剧本
	"GET /ops/files/paging":     true,
	"POST /ops/files/upload":    true,
	"DELETE /ops/files/:":       true,
	"POST /ops/distributions":   true,
	"GET /ops/runs/paging":      true,
	"GET /ops/runs/:":           true,
	"GET /ops/playbooks/paging": true,
	"GET /ops/playbooks/:":      true,
	"POST /ops/playbooks":       true,
	"PUT /ops/playbooks/:":      true,
	"DELETE /ops/playbooks/:":   true,
	"POST /ops/playbooks/:/run": true,
	// 合规报表
	"GET /reports/paging":   true,
	"GET /reports/schedule": true,
	"PUT /reports/schedule": true,
	"POST /reports":         true,
	"GET /reports/:":        true,
	"GET /reports/:/export": true,
	"DELETE /reports/:":     true,
	// 会话共享
	"GET /sessions/participants":           true,
	"GET /sessions/:/participants":         true,
	"POST /sessions/:/participants/:/kick": true,
	"GET /sessions/:/share-events":         true,
	// 工单审批
	"GET /tickets/paging":       true,
	"GET /tickets/:":            true,
	"POST /tickets/:/revoke":    true,
	"GET /approval-rules":       true,
	"GET /approval-rules/scope": true,
	"PUT /approval-rules/scope": true,
	"POST /approval-rules":      true,
	"PUT /approval-rules/:":     true,
	"DELETE /approval-rules/:":  true,
	// 多组织
	"GET /organizations":          true,
	"GET /organizations/paging":   true,
	"POST /organizations":         true,
	"PUT /organizations/:":        true,
	"DELETE /organizations/:":     true,
	"GET /org-members/paging":     true,
	"GET /org-members/candidates": true,
	"GET /org-members/:/roles":    true,
	"POST /org-members":           true,
	"PUT /org-members/:/roles":    true,
	"DELETE /org-members/:":       true,
	// 账号自动化
	"GET /account-automation/templates/paging":    true,
	"POST /account-automation/templates":          true,
	"GET /account-automation/templates/:":         true,
	"PUT /account-automation/templates/:":         true,
	"DELETE /account-automation/templates/:":      true,
	"POST /account-automation/templates/:/apply":  true,
	"POST /account-automation/push":               true,
	"POST /account-automation/rotate":             true,
	"POST /account-automation/discover":           true,
	"GET /account-automation/discoveries/paging":  true,
	"POST /account-automation/discoveries/import": true,
	"POST /account-automation/discoveries/ignore": true,
	"GET /account-automation/records/paging":      true,
}
