// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// KnownHost 资产、接入网关首次连接时记录的 SSH 主机密钥（TOFU），之后的连接必须一致
type KnownHost struct {
	ID          string          `gorm:"primary_key,type:varchar(80)" json:"id"` // asset:<资产ID> 或 gateway:<网关ID>
	KeyType     string          `gorm:"type:varchar(50)" json:"keyType"`
	PublicKey   string          `gorm:"type:text" json:"publicKey"` // authorized_keys 格式
	Fingerprint string          `gorm:"type:varchar(100)" json:"fingerprint"`
	Address     string          `gorm:"type:varchar(300)" json:"address"` // 首次记录时连接的地址，仅供排查
	Created     common.JsonTime `json:"created"`
	// 最近一次密钥不一致（连接被拒绝）的情况，管理员在资产、网关的「主机密钥」中查看；重置后清除
	MismatchFingerprint string           `gorm:"type:varchar(100)" json:"mismatchFingerprint"`
	MismatchAddress     string           `gorm:"type:varchar(300)" json:"mismatchAddress"`
	MismatchAt          *common.JsonTime `json:"mismatchAt"`
	MismatchCount       int              `gorm:"default:0" json:"mismatchCount"`
	// 记录时的算法协商顺序：0 为本版本之前（Go 默认顺序，RSA 优先，guacd 可能收到另一种密钥），
	// 1 为按 libssh2 的顺序（与 guacd 一致）。只有 1 才把密钥交给 guacd 校验，见 KnownHostService.GuacdHostKey
	NegotiationVersion int `gorm:"default:0" json:"negotiationVersion"`
}

// KnownHostNegotiationLibssh2 按 libssh2（guacd）的算法顺序协商后记录
const KnownHostNegotiationLibssh2 = 1

func (r *KnownHost) TableName() string {
	return "known_hosts"
}
