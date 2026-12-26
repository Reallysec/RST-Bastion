// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// UserPublicKey 用户在个人中心登记的 SSH 公钥，用于内置 SSH 服务的公钥登录。
// 替代按 authorized_keys 注释绑定用户名的旧方式。登录时按「登录用户名 + 公钥」查找，
// 唯一性只在同一用户内（user_id + fingerprint）：全局唯一时，任何人都能抢先登记别人的公钥让其无法登记、无法登录。
type UserPublicKey struct {
	ID          string           `gorm:"primaryKey;type:varchar(36)" json:"id"`
	UserId      string           `gorm:"type:varchar(36);uniqueIndex:idx_user_public_key_fp" json:"userId"`
	Name        string           `gorm:"type:varchar(200)" json:"name"`
	KeyType     string           `gorm:"type:varchar(50)" json:"keyType"`
	PublicKey   string           `gorm:"type:text" json:"publicKey"` // authorized_keys 格式（不含注释）
	Fingerprint string           `gorm:"type:varchar(100);uniqueIndex:idx_user_public_key_fp" json:"fingerprint"`
	Created     common.JsonTime  `json:"created"`
	LastUsed    *common.JsonTime `json:"lastUsed"`
}

func (r *UserPublicKey) TableName() string {
	return "user_public_keys"
}
