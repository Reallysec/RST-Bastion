// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

// WebauthnCredential 用户登记的通行密钥（WebAuthn 凭证）。Data 是 go-webauthn 的 Credential（JSON），
// 含公钥、签名计数等；CredentialID 是凭证 ID 的 base64url，全局唯一
type WebauthnCredential struct {
	ID           string `gorm:"primaryKey;type:varchar(36)" json:"id"`
	UserID       string `gorm:"type:varchar(36);index" json:"-"`
	CredentialID string `gorm:"type:varchar(512);uniqueIndex" json:"-"`
	Name         string `gorm:"type:varchar(100)" json:"name"`
	Data         string `gorm:"type:text" json:"-"`
	Created      int64  `json:"created"`
	LastUsed     int64  `json:"lastUsed"`
}

func (r *WebauthnCredential) TableName() string {
	return "webauthn_credentials"
}
