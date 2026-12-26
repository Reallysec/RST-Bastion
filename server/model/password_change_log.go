// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// 改密日志的类别与动作
const (
	PasswordLogCategoryUser  = "user"  // 平台用户的登录密码
	PasswordLogCategoryAsset = "asset" // 资产账号、授权凭证的密码或私钥

	PasswordLogSelf       = "self"        // 用户自己修改
	PasswordLogForced     = "forced"      // 被要求改密（首次登录、过期、管理员要求）时修改
	PasswordLogAdminReset = "admin-reset" // 管理员重置
	PasswordLogCliReset   = "cli-reset"   // 命令行重置
	PasswordLogAssetEdit  = "asset-edit"  // 编辑资产的默认账号
	PasswordLogAccount    = "account-edit"
	PasswordLogCredential = "credential-edit"
	PasswordLogRotate     = "rotate" // 自动改密（账号自动化：手动或计划任务）
	PasswordLogPush       = "push"   // 账号推送（在目标主机上创建或更新账号并设置密钥）
)

// PasswordChangeLog 改密日志：谁在什么时候修改了哪个账号的密码、结果如何。不记录任何密码内容。
// 与操作日志一样只能查看、导出，不提供删除接口。
type PasswordChangeLog struct {
	ID           string          `gorm:"primaryKey;type:varchar(36)" json:"id"`
	Category     string          `gorm:"type:varchar(20);index" json:"category"`
	Action       string          `gorm:"type:varchar(30)" json:"action"`
	TargetId     string          `gorm:"type:varchar(36);index" json:"targetId"`
	TargetName   string          `gorm:"type:varchar(500)" json:"targetName"`  // 用户名，或资产名 / 凭证名
	AccountName  string          `gorm:"type:varchar(200)" json:"accountName"` // 资产上的登录账号
	Fields       string          `gorm:"type:varchar(100)" json:"fields"`      // 修改了哪些密钥：password,private-key,passphrase
	OperatorId   string          `gorm:"type:varchar(36);index" json:"operatorId"`
	OperatorName string          `gorm:"type:varchar(200)" json:"operatorName"`
	ClientIP     string          `gorm:"type:varchar(200)" json:"clientIp"`
	Success      bool            `json:"success"`
	Reason       string          `gorm:"type:varchar(1000)" json:"reason"`
	Created      common.JsonTime `gorm:"index" json:"created"`
}

func (r *PasswordChangeLog) TableName() string {
	return "password_change_logs"
}
