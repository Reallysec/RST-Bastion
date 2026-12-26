// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

// LicenseState 已导入的授权，只有一行（ID 固定为 current）。
// 令牌本身带签名，明文保存即可；每次启动都会重新验签。
type LicenseState struct {
	ID           string `gorm:"primary_key,type:varchar(36)"`
	LicenseID    string `gorm:"type:varchar(100)"`
	Mode         string `gorm:"type:varchar(20)"` // offline | online
	Token        string `gorm:"type:text"`
	LastSeenTime int64  // 见过的最晚时间（unix 秒），用于时钟回拨检测

	// 以下仅在线授权使用
	SessionToken    string `gorm:"type:text"`         // 激活后下发的会话令牌，绑定 license_id + 主机指纹
	SessionSecret   string `gorm:"type:varchar(500)"` // 心跳 HMAC 密钥，v2 加密保存，随 --new-encryption-key 轮换
	NextHeartbeatAt int64
	LastOkAt        int64  // 最近一次成功联系授权服务器（宽限期从这里起算）
	LastError       string `gorm:"type:varchar(500)"` // 最近一次同步失败原因，成功后清空
	CrlCheckedAt    int64  // 离线授权最近一次查询吊销列表
	Revoked         bool
	RevokeReason    string `gorm:"type:varchar(500)"`
	// 曾经验证过授权服务器的签名回执：之后心跳和激活必须带回执，不再接受旧版服务端的无回执响应
	// （否则假服务器把本机保存的授权令牌原样回传就能让宽限期一直延续）
	ReceiptSeen bool
}

func (LicenseState) TableName() string {
	return "license_states"
}
