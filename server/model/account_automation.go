// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// 账号自动化（专业版 account_automation）：账号模板、推送、自动改密、账号发现

// 账号模板的密钥类型与生成策略
const (
	SecretTypePassword = "password"
	SecretTypeSSHKey   = "ssh-key"

	SecretPolicyRandom = "random" // 每个资产随机生成
	SecretPolicyFixed  = "fixed"  // 所有资产使用模板里的同一个密钥
)

// AccountTemplate 账号模板：按模板在资产（或节点下的全部资产，包括之后加入节点的资产）上批量创建、更新账号。
// 固定密钥与资产账号一样用 v2 格式加密；随机密钥在应用到每个资产时生成，只存在资产账号上。
type AccountTemplate struct {
	ID           string `gorm:"primaryKey;type:varchar(36)" json:"id"`
	OrgId        string `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	Name         string `gorm:"type:varchar(200)" json:"name"`
	Username     string `gorm:"type:varchar(200)" json:"username"`
	SecretType   string `gorm:"type:varchar(20)" json:"secretType"`
	SecretPolicy string `gorm:"type:varchar(20)" json:"secretPolicy"`
	Password     string `gorm:"type:varchar(500)" json:"password"`
	PrivateKey   string `gorm:"type:text" json:"privateKey"`
	Passphrase   string `gorm:"type:varchar(500)" json:"passphrase"`
	// 随机密码与自动改密的密码规则
	PasswordLength  int    `json:"passwordLength"`
	PasswordCharset string `gorm:"type:varchar(100)" json:"passwordCharset"` // 逗号分隔：upper,lower,digit,symbol
	// 特权账号：推送时写入 sudoers；资产上的特权账号用来执行推送、改密和发现
	Privileged bool `json:"privileged"`
	// 适用的资产协议，逗号分隔；为空表示 ssh
	Protocols string `gorm:"type:varchar(200)" json:"protocols"`
	// 应用到资产（包括之后加入节点的资产）后自动推送到目标主机
	AutoPush    bool            `json:"autoPush"`
	Description string          `gorm:"type:varchar(500)" json:"description"`
	Encrypted   bool            `json:"encrypted"`
	Created     common.JsonTime `json:"created"`
	Updated     common.JsonTime `json:"updated"`
}

func (m AccountTemplate) TableName() string {
	return "account_templates"
}

// AccountTemplateTarget 模板应用的范围：资产或节点（节点包含子节点下的资产）
type AccountTemplateTarget struct {
	ID         string `gorm:"primaryKey;type:varchar(36)" json:"id"`
	TemplateId string `gorm:"type:varchar(36);index" json:"templateId"`
	TargetType string `gorm:"type:varchar(10)" json:"targetType"` // asset / node
	TargetId   string `gorm:"type:varchar(36);index" json:"targetId"`
}

func (m AccountTemplateTarget) TableName() string {
	return "account_template_targets"
}

// 账号变更记录的类型、触发方式与结果
const (
	AccountChangePush     = "push"
	AccountChangeRotate   = "rotate"
	AccountChangeDiscover = "discover"

	AccountTriggerManual = "manual"
	AccountTriggerJob    = "job"
	AccountTriggerAuto   = "auto" // 模板应用到新资产后自动推送

	AccountChangeSuccess = "success"
	AccountChangeFailed  = "failed"
)

// AccountChangeRecord 推送、改密、发现的执行记录。不含任何密钥，Message 里的命令输出已去掉密钥。
type AccountChangeRecord struct {
	ID         string          `gorm:"primaryKey;type:varchar(36)" json:"id"`
	OrgId      string          `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	Kind       string          `gorm:"type:varchar(20);index" json:"kind"`
	Trigger    string          `gorm:"type:varchar(20)" json:"trigger"`
	Status     string          `gorm:"type:varchar(20);index" json:"status"`
	AssetId    string          `gorm:"type:varchar(36);index" json:"assetId"`
	AssetName  string          `gorm:"type:varchar(500)" json:"assetName"`
	AccountId  string          `gorm:"type:varchar(36);index" json:"accountId"`
	Username   string          `gorm:"type:varchar(200)" json:"username"`
	TemplateId string          `gorm:"type:varchar(36)" json:"templateId"`
	JobId      string          `gorm:"type:varchar(36);index" json:"jobId"`
	Operator   string          `gorm:"type:varchar(200)" json:"operator"` // 操作人用户名；计划任务为空
	Message    string          `gorm:"type:varchar(2000)" json:"message"`
	Created    common.JsonTime `gorm:"index" json:"created"`
}

func (m AccountChangeRecord) TableName() string {
	return "account_change_records"
}

// 发现账号的处理状态
const (
	DiscoveredPending  = "pending"
	DiscoveredIgnored  = "ignored"
	DiscoveredImported = "imported"
)

// DiscoveredAccount 在目标主机上扫描到的账号（/etc/passwd 中的非系统用户和 root）
type DiscoveredAccount struct {
	ID         string          `gorm:"primaryKey;type:varchar(36)" json:"id"`
	OrgId      string          `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	AssetId    string          `gorm:"type:varchar(36);index" json:"assetId"`
	Username   string          `gorm:"type:varchar(200)" json:"username"`
	Uid        int             `json:"uid"`
	Home       string          `gorm:"type:varchar(500)" json:"home"`
	Shell      string          `gorm:"type:varchar(200)" json:"shell"`
	Sudo       bool            `json:"sudo"`                                 // 在 sudo/wheel/admin 组或 sudoers 中
	SudoGroups string          `gorm:"type:varchar(500)" json:"sudoGroups"`  // 所属的特权组
	LastLogin  string          `gorm:"type:varchar(200)" json:"lastLogin"`   // 目标主机 last 的输出，取不到时为空
	Status     string          `gorm:"type:varchar(20);index" json:"status"` // pending / ignored / imported
	Missing    bool            `json:"missing"`                              // 最近一次扫描时已不存在
	FirstSeen  common.JsonTime `json:"firstSeen"`
	LastSeen   common.JsonTime `json:"lastSeen"`
}

func (m DiscoveredAccount) TableName() string {
	return "discovered_accounts"
}
