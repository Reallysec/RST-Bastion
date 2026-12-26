// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// ObjectStorageID 对象存储配置只有一行
const ObjectStorageID = "default"

// ObjectStorageConfig S3 兼容对象存储（AWS S3、MinIO、阿里云 OSS / 腾讯云 COS 的 S3 接口），用于保存会话录像。
// AccessKey、SecretKey 加密存储，接口不返回明文
type ObjectStorageConfig struct {
	ID        string `gorm:"primaryKey;type:varchar(36)" json:"id"`
	Enabled   bool   `json:"enabled"`
	Endpoint  string `gorm:"type:varchar(500)" json:"endpoint"` // http(s)://host[:port]，不带协议时按 https
	Region    string `gorm:"type:varchar(100)" json:"region"`
	Bucket    string `gorm:"type:varchar(255)" json:"bucket"`
	Prefix    string `gorm:"type:varchar(500)" json:"prefix"`
	AccessKey string `gorm:"type:varchar(1000)" json:"accessKey"`
	SecretKey string `gorm:"type:varchar(1000)" json:"secretKey"`
	PathStyle bool   `json:"pathStyle"`
	// 跳过 TLS 证书校验（自签名证书的私有部署）
	SkipVerify bool `json:"skipVerify"`
	// 上传成功后保留本地录像
	KeepLocal bool            `json:"keepLocal"`
	Updated   common.JsonTime `json:"updated"`
}

func (ObjectStorageConfig) TableName() string {
	return "object_storage_configs"
}

// 录像上传状态
const (
	RecordingPending  = "pending"  // 等待上传（含失败后等待重试）
	RecordingUploaded = "uploaded" // 已上传并校验
	RecordingFailed   = "failed"   // 重试次数用尽，需要手动重试
	RecordingDeleting = "deleting" // 会话已删除，远端对象等待删除
)

// RecordingObject 会话录像在对象存储中的位置与上传状态（每个会话一行）
type RecordingObject struct {
	SessionId string `gorm:"primaryKey;type:varchar(36)" json:"sessionId"`
	Status    string `gorm:"type:varchar(20);index" json:"status"`
	// Endpoint、Bucket 上传时的存储地址与存储桶：读取、删除都按这里，不按当前配置（配置可能已改）
	Endpoint  string `gorm:"type:varchar(255)" json:"endpoint"`
	Bucket    string `gorm:"type:varchar(255)" json:"bucket"`
	ObjectKey string `gorm:"type:varchar(1000)" json:"objectKey"`
	Size      int64  `json:"size"`
	// 本地文件的 SHA-256（十六进制），供核对下载的录像
	Sha256       string          `gorm:"type:varchar(64)" json:"sha256"`
	Attempts     int             `json:"attempts"`
	LastError    string          `gorm:"type:varchar(1000)" json:"lastError"`
	LocalDeleted bool            `json:"localDeleted"`
	NextAttempt  common.JsonTime `gorm:"index" json:"nextAttempt"`
	UploadedAt   common.JsonTime `json:"uploadedAt"`
	Created      common.JsonTime `json:"created"`
}

func (RecordingObject) TableName() string {
	return "recording_objects"
}
