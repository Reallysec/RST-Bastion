// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dto

import "next-terminal/server/model"

type RU struct {
	UserGroupId  string   `json:"userGroupId"`
	UserId       string   `json:"userId"`
	StrategyId   string   `json:"strategyId"`
	ResourceType string   `json:"resourceType"`
	ResourceIds  []string `json:"resourceIds"`
}

type UR struct {
	ResourceId   string   `json:"resourceId"`
	ResourceType string   `json:"resourceType"`
	UserIds      []string `json:"userIds"`
}

type Backup struct {
	Users      []model.User      `json:"users"`
	UserGroups []model.UserGroup `json:"user_groups"`

	Storages         []model.Storage          `json:"storages"`
	Strategies       []model.Strategy         `json:"strategies"`
	AccessSecurities []model.AccessSecurity   `json:"access_securities"`
	AccessGateways   []model.AccessGateway    `json:"access_gateways"`
	Commands         []model.Command          `json:"commands"`
	Credentials      []model.Credential       `json:"credentials"`
	Assets           []map[string]interface{} `json:"assets"`
	Jobs             []model.Job              `json:"jobs"`
	// 资产授权（旧版本备份没有此字段）
	Authorised []model.Authorised `json:"authorised"`
	// 命令过滤器与规则（旧版本备份没有此字段）
	CommandFilters     []model.CommandFilter     `json:"command_filters"`
	CommandFilterRules []model.CommandFilterRule `json:"command_filter_rules"`
	// 资产上的其他账号（明文，整个备份文件加密；旧版本备份没有此字段）
	AssetAccounts []model.AssetAccount `json:"asset_accounts"`
	// 资产节点与资产所属节点（旧版本备份没有此字段）
	AssetNodes    []model.AssetNode    `json:"asset_nodes"`
	AssetNodeRefs []model.AssetNodeRef `json:"asset_node_refs"`
	// 账号模板与应用范围（模板固定密钥为明文，整个备份文件加密；旧版本备份没有此字段）
	AccountTemplates       []model.AccountTemplate       `json:"account_templates"`
	AccountTemplateTargets []model.AccountTemplateTarget `json:"account_template_targets"`
	// 录像对象存储配置（密钥为明文，整个备份文件加密；旧版本备份没有此字段）
	ObjectStorage *model.ObjectStorageConfig `json:"object_storage,omitempty"`
	// 组织与组织成员（多组织；旧版本备份没有此字段，其数据恢复到默认组织）
	Organizations []model.Organization `json:"organizations"`
	OrgMembers    []model.OrgMember    `json:"org_members"`
}
