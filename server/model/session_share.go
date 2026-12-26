// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// 会话共享模式
const (
	ShareModeView    = "view"    // 只读观看
	ShareModeControl = "control" // 可以协同操作（所有者可随时收回）
)

// 会话共享状态
const (
	ShareStatusActive  = "active"
	ShareStatusRevoked = "revoked" // 所有者结束共享
	ShareStatusEnded   = "ended"   // 会话已结束
)

// SessionShare 在线会话的共享：所有者把会话分享给指定的已登录用户，凭共享码加入
type SessionShare struct {
	ID        string `gorm:"primaryKey;type:varchar(36)" json:"id"`
	OrgId     string `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	SessionId string `gorm:"type:varchar(36);index" json:"sessionId"`
	// 共享码（大写字母与数字，不含易混淆字符），用于链接与手动输入；只有被邀请的用户能凭它加入
	Code    string `gorm:"type:varchar(32);uniqueIndex" json:"code"`
	Creator string `gorm:"type:varchar(36);index" json:"creator"`
	Mode    string `gorm:"type:varchar(20)" json:"mode"`
	// 被邀请的用户 ID，逗号分隔
	Users string `gorm:"type:text" json:"-"`
	// 同时在线的加入者上限
	MaxJoiners int `json:"maxJoiners"`
	// 所有者暂时收回了操作权（只对 control 模式有意义）
	ControlPaused bool            `json:"controlPaused"`
	Status        string          `gorm:"type:varchar(20);index" json:"status"`
	ExpiresAt     common.JsonTime `json:"expiresAt"`
	Created       common.JsonTime `json:"created"`
}

func (SessionShare) TableName() string {
	return "session_shares"
}

// 协作记录的动作
const (
	ShareEventCreate     = "create"      // 创建共享
	ShareEventJoin       = "join"        // 加入
	ShareEventLeave      = "leave"       // 离开（明细里是输入统计）
	ShareEventInput      = "input"       // 开始输入（每次获得操作权后的第一次输入）
	ShareEventControlOn  = "control-on"  // 所有者交还操作权
	ShareEventControlOff = "control-off" // 所有者收回操作权
	ShareEventRevoke     = "revoke"      // 所有者结束共享
	ShareEventKick       = "kick"        // 被所有者或管理员移出
	ShareEventEnd        = "end"         // 会话结束、共享随之结束
	ShareEventExpire     = "expire"      // 共享到期
)

// SessionShareEvent 会话的协作审计：加入、离开、输入、操作权变更、移出
type SessionShareEvent struct {
	ID        string          `gorm:"primaryKey;type:varchar(36)" json:"id"`
	SessionId string          `gorm:"type:varchar(36);index" json:"sessionId"`
	ShareId   string          `gorm:"type:varchar(36);index" json:"shareId"`
	UserId    string          `gorm:"type:varchar(36)" json:"userId"`
	Action    string          `gorm:"type:varchar(20)" json:"action"`
	Detail    string          `gorm:"type:varchar(500)" json:"detail"`
	ClientIP  string          `gorm:"type:varchar(200)" json:"clientIp"`
	Created   common.JsonTime `gorm:"index" json:"created"`
}

func (SessionShareEvent) TableName() string {
	return "session_share_events"
}
