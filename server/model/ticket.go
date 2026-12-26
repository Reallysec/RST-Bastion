// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// 工单类型
const (
	TicketTypeAsset   = "asset"   // 申请资产访问
	TicketTypeLogin   = "login"   // 登录审批
	TicketTypeCommand = "command" // 命令复核
)

// 工单状态
const (
	TicketPending  = "pending"
	TicketApproved = "approved"
	TicketRejected = "rejected"
	TicketTimeout  = "timeout"  // 审批超时（登录、命令复核）
	TicketCanceled = "canceled" // 申请人撤回
	TicketClosed   = "closed"   // 资产申请：授权已到期回收或被提前回收
)

// Ticket 工单：资产申请、登录审批、命令复核共用一张表，按 Type 区分用到的字段
type Ticket struct {
	ID        string `gorm:"primaryKey;type:varchar(36)" json:"id"`
	OrgId     string `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	Type      string `gorm:"type:varchar(20);index" json:"type"`
	Status    string `gorm:"type:varchar(20);index" json:"status"`
	Applicant string `gorm:"type:varchar(36);index" json:"applicant"`
	Reason    string `gorm:"type:varchar(1000)" json:"reason"`

	// 资产申请：逗号分隔的资产、节点 ID；限定账号（逗号分隔的用户名，空表示不限）；有效期（Unix 毫秒）
	AssetIds  string `gorm:"type:text" json:"assetIds"`
	NodeIds   string `gorm:"type:text" json:"nodeIds"`
	Accounts  string `gorm:"type:varchar(1000)" json:"accounts"`
	ValidFrom int64  `gorm:"default:0" json:"validFrom"`
	ValidTo   int64  `gorm:"default:0" json:"validTo"`
	// 审批时指定（可选）：授权策略、命令过滤器
	StrategyId      string `gorm:"type:varchar(36)" json:"strategyId"`
	CommandFilterId string `gorm:"type:varchar(36)" json:"commandFilterId"`

	// 登录审批、命令复核：来源 IP；命令复核：会话、资产与命令
	ClientIP  string `gorm:"type:varchar(200)" json:"clientIp"`
	UserAgent string `gorm:"type:varchar(500)" json:"userAgent"`
	// 登录审批：发起渠道（web 网页登录 / terminal 内置 SSH）；同一用户、地址、渠道与客户端再次登录时复用等待中的工单，ReuseCount 记复用次数；
	// 通过后只放行一次登录，Consumed 为已被某次登录使用
	Channel    string `gorm:"type:varchar(20)" json:"channel"`
	ReuseCount int    `gorm:"default:0" json:"reuseCount"`
	Consumed   bool   `gorm:"default:false" json:"consumed"`
	SessionId  string `gorm:"type:varchar(36);index" json:"sessionId"`
	AssetId    string `gorm:"type:varchar(36)" json:"assetId"`
	Command    string `gorm:"type:text" json:"command"`
	// Typed 命令复核：与回显（将要执行的命令）不同的键入内容
	Typed string `gorm:"type:text" json:"typed"`
	// Typists 命令复核：共享会话中输入这一行的用户（逗号分隔，按输入字符数从多到少），他们与申请人都不能审批
	Typists string `gorm:"type:varchar(1000)" json:"typists"`

	// 登录审批、命令复核的审批截止时间（Unix 毫秒），超过即视为拒绝
	Deadline int64 `gorm:"default:0" json:"deadline"`

	// NotExecuted 命令复核已通过但没有执行时的原因（等待期间取消、会话结束、授权失效等）
	NotExecuted string `gorm:"type:varchar(200)" json:"notExecuted"`

	Handler string          `gorm:"type:varchar(36)" json:"handler"`
	Comment string          `gorm:"type:varchar(1000)" json:"comment"`
	Handled int64           `gorm:"default:0" json:"handled"` // 审批时间（Unix 毫秒）
	Closed  int64           `gorm:"default:0" json:"closed"`  // 资产申请的授权回收时间（Unix 毫秒）
	Created common.JsonTime `gorm:"index" json:"created"`
}

func (Ticket) TableName() string {
	return "tickets"
}

// TicketApprover 工单创建时确定的审批人（之后修改审批规则不影响已提交的工单）
type TicketApprover struct {
	ID       string `gorm:"primaryKey;type:varchar(36)" json:"id"`
	TicketId string `gorm:"type:varchar(36);index" json:"ticketId"`
	UserId   string `gorm:"type:varchar(36);index" json:"userId"`
}

func (TicketApprover) TableName() string {
	return "ticket_approvers"
}

// TicketForPage 列表项，附带申请人、审批人名称
type TicketForPage struct {
	Ticket
	ApplicantName string `json:"applicantName"`
	HandlerName   string `json:"handlerName"`
}

// ApprovalRule 审批规则：某类工单由哪些用户、哪些角色的成员审批。
// NodeId 不为空时只适用于涉及该节点（含子节点）下资产的资产申请和命令复核；同一工单命中多条规则时审批人取并集
type ApprovalRule struct {
	ID      string          `gorm:"primaryKey;type:varchar(36)" json:"id"`
	OrgId   string          `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	Name    string          `gorm:"type:varchar(200)" json:"name"`
	Type    string          `gorm:"type:varchar(20);index" json:"type"`
	NodeId  string          `gorm:"type:varchar(36)" json:"nodeId"`
	UserIds string          `gorm:"type:text" json:"userIds"`
	RoleIds string          `gorm:"type:text" json:"roleIds"`
	Created common.JsonTime `json:"created"`
}

func (ApprovalRule) TableName() string {
	return "approval_rules"
}
