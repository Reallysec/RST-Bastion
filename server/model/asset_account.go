// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// AssetAccount 资产上的其他登录账号。资产本身的账号是「默认账号」（ID 为空），这里存放额外的账号，
// 例如同一台主机上的 root 与普通运维账号。密钥类字段与资产一样用 v2 格式加密。
type AssetAccount struct {
	ID           string          `gorm:"primary_key,type:varchar(36)" json:"id"`
	OrgId        string          `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	AssetId      string          `gorm:"index,type:varchar(36)" json:"assetId"`
	Name         string          `gorm:"type:varchar(500)" json:"name"`
	AccountType  string          `gorm:"type:varchar(20)" json:"accountType"` // custom / private-key / credential
	Username     string          `gorm:"type:varchar(200)" json:"username"`
	Password     string          `gorm:"type:varchar(500)" json:"password"`
	PrivateKey   string          `gorm:"type:text" json:"privateKey"`
	Passphrase   string          `gorm:"type:varchar(500)" json:"passphrase"`
	CredentialId string          `gorm:"index,type:varchar(36)" json:"credentialId"`
	Description  string          `gorm:"type:varchar(500)" json:"description"`
	Encrypted    bool            `json:"encrypted"`
	Created      common.JsonTime `json:"created"`

	// 账号自动化（见 account_automation.go）
	TemplateId   string          `gorm:"index,type:varchar(36)" json:"templateId"` // 由账号模板创建
	Source       string          `gorm:"type:varchar(20)" json:"source"`           // 空：手工添加；template；discovered
	Privileged   bool            `json:"privileged"`                               // 特权账号：用来执行推送、改密和发现
	Unmanaged    bool            `json:"unmanaged"`                                // 从发现导入、没有密钥，不参与推送和改密
	PushStatus   string          `gorm:"type:varchar(20)" json:"pushStatus"`
	PushedAt     common.JsonTime `json:"pushedAt"`
	RotateStatus string          `gorm:"type:varchar(20)" json:"rotateStatus"`
	RotatedAt    common.JsonTime `json:"rotatedAt"`
}

func (m AssetAccount) TableName() string {
	return "asset_accounts"
}

// AccountOption 接入时可选的账号（不含密钥）。默认账号的 ID 为空字符串。
type AccountOption struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Username string `json:"username"`
}
