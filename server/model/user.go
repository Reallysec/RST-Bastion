// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import (
	"next-terminal/server/common"
)

type User struct {
	ID         string          `gorm:"primary_key,type:varchar(36)" json:"id"`
	Username   string          `gorm:"index,type:varchar(200)" json:"username"`
	Password   string          `gorm:"type:varchar(500)" json:"password"`
	Nickname   string          `gorm:"type:varchar(500)" json:"nickname"`
	TOTPSecret string          `json:"-"`
	Online     *bool           `json:"online"`
	Status     string          `gorm:"type:varchar(10)" json:"status"`
	Created    common.JsonTime `json:"created"`
	Type       string          `gorm:"type:varchar(20)" json:"type"`
	Mail       string          `gorm:"type:varchar(500)" json:"mail"`
	Source     string          `gorm:"type:varchar(20)" json:"source"`
	// 外部身份：OIDC 为 issuer + sub，LDAP 为 "ldap" + objectGUID/entryUUID。账号按它与外部身份绑定，不按可变的用户名
	ExternalIssuer string   `gorm:"type:varchar(255);index:idx_users_external,priority:1" json:"-"`
	ExternalID     string   `gorm:"type:varchar(255);index:idx_users_external,priority:2" json:"-"`
	Roles          []string `gorm:"-" json:"roles"`
	// 最近一次设置密码的时间（Unix 毫秒），用于密码有效期
	PasswordChangedAt int64 `gorm:"default:0" json:"passwordChangedAt"`
	// 下次登录必须先修改密码（新建或被管理员重置且开启了强制改密、首次安装的管理员）
	MustChangePassword bool `gorm:"default:false" json:"mustChangePassword"`
	// 手机号：短信验证码（多因素认证）发往这里。由管理员设置，或用户本人在个人中心验证新号码后修改
	Phone string `gorm:"type:varchar(32)" json:"phone"`
	// 默认组织：登录后、内置 SSH、API 令牌未指定组织时使用（docs/MULTI_ORG.md）
	DefaultOrgId string `gorm:"type:varchar(36)" json:"defaultOrgId"`
}

type UserForPage struct {
	ID               string          `json:"id"`
	Username         string          `json:"username"`
	Nickname         string          `json:"nickname"`
	TOTPSecret       string          `json:"totpSecret"`
	Mail             string          `json:"mail"`
	Online           bool            `json:"online"`
	Status           string          `json:"status"`
	Created          common.JsonTime `json:"created"`
	Type             string          `json:"type"`
	Source           string          `json:"source"`
	Phone            string          `json:"phone"`
	SharerAssetCount int64           `json:"sharerAssetCount"`
}

func (r *User) TableName() string {
	return "users"
}
