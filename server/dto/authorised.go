// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dto

import "next-terminal/server/common"

type AuthorisedAsset struct {
	AssetIds        []string `json:"assetIds"`
	CommandFilterId string   `json:"commandFilterId"`
	StrategyId      string   `json:"strategyId"`
	ValidFrom       int64    `json:"validFrom"`
	ValidTo         int64    `json:"validTo"`
	Accounts        string   `json:"accounts"`
	UserId          string   `json:"userId"`
	UserGroupId     string   `json:"userGroupId"`
}

type AuthorisedUser struct {
	UserIds         []string `json:"userIds"`
	CommandFilterId string   `json:"commandFilterId"`
	StrategyId      string   `json:"strategyId"`
	ValidFrom       int64    `json:"validFrom"`
	ValidTo         int64    `json:"validTo"`
	Accounts        string   `json:"accounts"`
	AssetId         string   `json:"assetId"`
}

type AuthorisedUserGroup struct {
	UserGroupIds    []string `json:"UserGroupIds"`
	CommandFilterId string   `json:"commandFilterId"`
	StrategyId      string   `json:"strategyId"`
	ValidFrom       int64    `json:"validFrom"`
	ValidTo         int64    `json:"validTo"`
	Accounts        string   `json:"accounts"`
	AssetId         string   `json:"assetId"`
}

type AssetPageForAuthorised struct {
	Id                string          `json:"id"`
	AssetId           string          `json:"assetId"`
	AssetName         string          `json:"assetName"`
	StrategyId        string          `json:"strategyId"`
	StrategyName      string          `json:"strategyName"`
	CommandFilterName string          `json:"commandFilterName"`
	ValidFrom         int64           `json:"validFrom"`
	ValidTo           int64           `json:"validTo"`
	Accounts          string          `json:"accounts"`
	Created           common.JsonTime `json:"created"`
}

type UserPageForAuthorised struct {
	Id                string          `json:"id"`
	UserId            string          `json:"userId"`
	UserName          string          `json:"userName"`
	StrategyId        string          `json:"strategyId"`
	StrategyName      string          `json:"strategyName"`
	CommandFilterName string          `json:"commandFilterName"`
	ValidFrom         int64           `json:"validFrom"`
	ValidTo           int64           `json:"validTo"`
	Accounts          string          `json:"accounts"`
	Created           common.JsonTime `json:"created"`
}

type UserGroupPageForAuthorised struct {
	Id                string          `json:"id"`
	UserGroupId       string          `json:"userGroupId"`
	UserGroupName     string          `json:"userGroupName"`
	StrategyId        string          `json:"strategyId"`
	StrategyName      string          `json:"strategyName"`
	CommandFilterName string          `json:"commandFilterName"`
	ValidFrom         int64           `json:"validFrom"`
	ValidTo           int64           `json:"validTo"`
	Accounts          string          `json:"accounts"`
	Created           common.JsonTime `json:"created"`
}

// AuthorisedNode 把节点（含子节点下的全部资产）授权给用户或用户组
type AuthorisedNode struct {
	NodeIds         []string `json:"nodeIds"`
	CommandFilterId string   `json:"commandFilterId"`
	StrategyId      string   `json:"strategyId"`
	ValidFrom       int64    `json:"validFrom"`
	ValidTo         int64    `json:"validTo"`
	Accounts        string   `json:"accounts"`
	UserId          string   `json:"userId"`
	UserGroupId     string   `json:"userGroupId"`
}

type NodePageForAuthorised struct {
	Id                string          `json:"id"`
	NodeId            string          `json:"nodeId"`
	NodeName          string          `json:"nodeName"`
	StrategyId        string          `json:"strategyId"`
	StrategyName      string          `json:"strategyName"`
	CommandFilterName string          `json:"commandFilterName"`
	ValidFrom         int64           `json:"validFrom"`
	ValidTo           int64           `json:"validTo"`
	Accounts          string          `json:"accounts"`
	Created           common.JsonTime `json:"created"`
}
