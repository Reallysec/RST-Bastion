// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import (
	"time"

	"next-terminal/server/common"
)

// Authorised 资产授权
type Authorised struct {
	ID              string `gorm:"primary_key,type:varchar(36)" json:"id"`
	OrgId           string `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	AssetId         string `gorm:"index,type:varchar(36)" json:"assetId"`
	CommandFilterId string `gorm:"index,type:varchar(36)" json:"commandFilterId"`
	StrategyId      string `gorm:"index,type:varchar(36)" json:"strategyId"`
	UserId          string `gorm:"index,type:varchar(36)" json:"userId"`
	UserGroupId     string `gorm:"index,type:varchar(36)" json:"userGroupId"`
	// 按节点授权：NodeId 不为空时 AssetId 为空，授权覆盖该节点及其子节点下的全部资产（包括之后加入的）
	NodeId string `gorm:"index,type:varchar(36)" json:"nodeId"`
	// 有效期（Unix 毫秒），0 表示不限。到期后授权失效，在线会话由定时任务断开
	ValidFrom int64 `gorm:"default:0" json:"validFrom"`
	ValidTo   int64 `gorm:"default:0" json:"validTo"`
	// 可使用的账号：逗号分隔的登录用户名，空表示资产上的全部账号。按用户名限定，一次授权多个资产时同样适用
	Accounts string          `gorm:"type:varchar(1000)" json:"accounts"`
	Created  common.JsonTime `json:"created"`
	// 由资产申请工单审批通过后创建的授权：ID 按工单单独生成，不覆盖管理员直接授予的同一资产授权；到期后自动删除
	TicketId string `gorm:"index,type:varchar(36)" json:"ticketId"`
}

func (m Authorised) TableName() string {
	return "authorised"
}

// ActiveAt 授权在 now 时刻是否有效
func (m Authorised) ActiveAt(now time.Time) bool {
	ms := now.UnixMilli()
	return (m.ValidFrom == 0 || ms >= m.ValidFrom) && (m.ValidTo == 0 || ms < m.ValidTo)
}
