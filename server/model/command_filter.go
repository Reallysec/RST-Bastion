// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// CommandFilter 命令过滤器：一组按优先级匹配的规则，在资产授权时绑定，限制 SSH 终端中可执行的命令
type CommandFilter struct {
	ID      string          `gorm:"primary_key,type:varchar(36)" json:"id"`
	OrgId   string          `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	Name    string          `gorm:"type:varchar(500)" json:"name"`
	Created common.JsonTime `json:"created"`
}

func (r *CommandFilter) TableName() string {
	return "command_filters"
}

const (
	CommandRuleTypeCommand = "command" // 命令：与命令（或管道、; && || 分隔的每一段）开头的词完全一致
	CommandRuleTypeRegexp  = "regexp"  // 正则：匹配整条命令
	CommandRuleReject      = "reject"
	CommandRuleAllow       = "allow"
	// 复核：命令暂不执行，审批人通过后才执行，驳回或超时视为拒绝（专业版）
	CommandRuleReview = "review"
	// 告警：放行并通知审批人；命令复核不可用时通知超级管理员
	CommandRuleAlert = "alert"
)

// CommandFilterRule 命令过滤规则。优先级数字越小越先匹配，第一条命中的规则决定拒绝或放行，均未命中时放行
type CommandFilterRule struct {
	ID              string          `gorm:"primary_key,type:varchar(36)" json:"id"`
	CommandFilterId string          `gorm:"index,type:varchar(36)" json:"commandFilterId"`
	Type            string          `gorm:"type:varchar(20)" json:"type"`
	Command         string          `gorm:"type:varchar(1000)" json:"command"`
	Action          string          `gorm:"type:varchar(20)" json:"action"`
	Priority        int             `json:"priority"`
	Enabled         bool            `json:"enabled"`
	Created         common.JsonTime `json:"created"`
}

func (r *CommandFilterRule) TableName() string {
	return "command_filter_rules"
}

// CommandFilterForPage 列表项，附带规则数
type CommandFilterForPage struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Created   common.JsonTime `json:"created"`
	RuleCount int64           `json:"ruleCount"`
}
