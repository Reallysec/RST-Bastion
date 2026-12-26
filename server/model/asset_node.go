// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// AssetNode 资产节点（多级分组）。ParentId 为空表示顶级节点。
type AssetNode struct {
	ID       string          `gorm:"primary_key,type:varchar(36)" json:"id"`
	OrgId    string          `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	ParentId string          `gorm:"index,type:varchar(36)" json:"parentId"`
	Name     string          `gorm:"type:varchar(200)" json:"name"`
	Sort     int             `gorm:"default:0" json:"sort"`
	Created  common.JsonTime `json:"created"`
}

func (m AssetNode) TableName() string {
	return "asset_nodes"
}

// AssetNodeRef 资产所属节点，一个资产可以属于多个节点
type AssetNodeRef struct {
	ID      string `gorm:"primary_key,type:varchar(36)" json:"id"`
	AssetId string `gorm:"index,type:varchar(36)" json:"assetId"`
	NodeId  string `gorm:"index,type:varchar(36)" json:"nodeId"`
}

func (m AssetNodeRef) TableName() string {
	return "asset_node_refs"
}
