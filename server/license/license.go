// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

// Package license 是授权的门面：功能键、当前授权状态、功能与容量检查。
//
// 核心代码只依赖本包。授权的导入、验签、激活与同步在 server/ee/license，由它在 init 里调用 SetProvider 接入；
// 没有接入实现的构建就是社区版。
package license

import (
	"slices"
	"time"
)

// Unlimited 不限
const Unlimited = -1

// 已开源的能力：任何版本都可用，不再检查授权。键仍随授权签发，已发布的旧版本会检查
const (
	FeatureAccessGateway = "access_gateway"
	FeatureScheduledJobs = "scheduled_jobs"
	FeatureFileEdit      = "file_edit"
	FeatureMFA           = "mfa"
	FeatureDatabase      = "database"
	FeatureNativeClient  = "native_client"
	FeatureObjectStorage = "object_storage"
)

// 需要授权的能力。键与 license-server deploy/tiers/bastion.json 一致，签进令牌后不能改名
const (
	// OIDC、企业微信、钉钉、飞书登录（LDAP/AD 已开源，不检查）
	FeatureSSO = "sso"
	// 资产申请工单、登录审批
	FeatureTickets = "tickets"
	// 命令复核（审批通过后才执行）
	FeatureCommandReview = "command_review"
)

// EnhancedFeatures 授权里可能出现的全部功能键
var EnhancedFeatures = []string{
	FeatureAccessGateway, FeatureScheduledJobs, FeatureFileEdit, FeatureMFA, FeatureDatabase, FeatureNativeClient, FeatureObjectStorage,
	FeatureSSO, FeatureTickets, FeatureCommandReview,
}

// EditionCommunity 不含授权实现的构建
const EditionCommunity = "community"

// 授权状态
const (
	StateUnlicensed = "unlicensed"
	StateActive     = "active"
	StateExpired    = "expired"
	StateRevoked    = "revoked"
	StateInvalid    = "invalid"
)

// Status 当前生效的授权
type Status struct {
	Edition     string     `json:"edition"` // community | free | trial | professional | enterprise
	State       string     `json:"state"`
	Message     string     `json:"message,omitempty"` // 授权未生效的原因
	Warning     string     `json:"warning,omitempty"` // 授权仍生效，但需要处理（如同步失败、处于宽限期）
	Mode        string     `json:"mode,omitempty"`
	LicenseID   string     `json:"licenseId,omitempty"`
	LicenseType string     `json:"licenseType,omitempty"`
	Customer    string     `json:"customer,omitempty"`
	ExpiresAt   *time.Time `json:"expiresAt,omitempty"`
	LastSyncAt  *time.Time `json:"lastSyncAt,omitempty"`
	Features    []string   `json:"features"`
	MaxAssets   int        `json:"maxAssets"`
	MaxUsers    int        `json:"maxUsers"`
	MaxNodes    int        `json:"maxNodes"`
}

// Has 是否开通某项增强能力
func (s Status) Has(feature string) bool {
	return slices.Contains(s.Features, feature)
}
