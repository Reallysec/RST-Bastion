// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import (
	"next-terminal/server/common"
)

type Session struct {
	ID               string          `gorm:"primary_key,type:varchar(36)" json:"id"`
	OrgId            string          `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	Protocol         string          `gorm:"type:varchar(20)" json:"protocol"`
	IP               string          `gorm:"type:varchar(200)" json:"ip"`
	Port             int             `json:"port"`
	ConnectionId     string          `gorm:"type:varchar(50)" json:"connectionId"`
	AssetId          string          `gorm:"index,type:varchar(36)" json:"assetId"`
	Username         string          `gorm:"type:varchar(200)" json:"username"`
	Password         string          `gorm:"type:varchar(500)" json:"password"`
	Creator          string          `gorm:"index,type:varchar(36)" json:"creator"`
	ClientIP         string          `gorm:"type:varchar(200)" json:"clientIp"`
	Width            int             `json:"width"`
	Height           int             `json:"height"`
	Status           string          `gorm:"index,type:varchar(20)" json:"status"`
	Recording        string          `gorm:"type:varchar(1000)" json:"recording"`
	RecordingExpired bool            `gorm:"default:false" json:"recordingExpired"` // 录像已到保留时长并删除
	PrivateKey       string          `gorm:"type:text" json:"privateKey"`
	Passphrase       string          `gorm:"type:varchar(500)" json:"passphrase"`
	Code             int             `json:"code"`
	Message          string          `json:"message"`
	ConnectedTime    common.JsonTime `json:"connectedTime"`
	DisconnectedTime common.JsonTime `json:"disconnectedTime"`

	Mode            string `gorm:"type:varchar(10)" json:"mode"`
	FileSystem      string `gorm:"type:varchar(1)" json:"fileSystem"` // 1 = true, 0 = false
	Upload          string `gorm:"type:varchar(1)" json:"upload"`
	Download        string `gorm:"type:varchar(1)" json:"download"`
	Delete          string `gorm:"type:varchar(1)" json:"delete"`
	Rename          string `gorm:"type:varchar(1)" json:"rename"`
	Edit            string `gorm:"type:varchar(1)" json:"edit"`
	CreateDir       string `gorm:"type:varchar(1)" json:"createDir"`
	Copy            string `gorm:"type:varchar(1)" json:"copy"`
	Paste           string `gorm:"type:varchar(1)" json:"paste"`
	StorageId       string `gorm:"type:varchar(36)" json:"storageId"`
	AccessGatewayId string `gorm:"type:varchar(36)" json:"accessGatewayId"`
	// 创建会话时从资产授权取得的命令过滤器，SSH 终端按它拦截命令
	CommandFilterId string `gorm:"type:varchar(36)" json:"commandFilterId"`
	// 使用的资产账号，空为资产的默认账号
	AccountId    string `gorm:"type:varchar(36)" json:"accountId"`
	Reviewed     bool   `gorm:"type:tinyint(1)" json:"reviewed"`
	CommandCount int64  `json:"commandCount"`
}

func (r *Session) TableName() string {
	return "sessions"
}

type SessionForPage struct {
	ID               string          `json:"id"`
	Protocol         string          `json:"protocol"`
	IP               string          `json:"ip"`
	Port             int             `json:"port"`
	Username         string          `json:"username"`
	ConnectionId     string          `json:"connectionId"`
	AssetId          string          `json:"assetId"`
	Creator          string          `json:"creator"`
	ClientIP         string          `json:"clientIp"`
	Width            int             `json:"width"`
	Height           int             `json:"height"`
	Status           string          `json:"status"`
	Recording        string          `json:"recording"`
	RecordingExpired bool            `json:"recordingExpired"`
	ConnectedTime    common.JsonTime `json:"connectedTime"`
	DisconnectedTime common.JsonTime `json:"disconnectedTime"`
	AssetName        string          `json:"assetName"`
	CreatorName      string          `json:"creatorName"`
	Code             int             `json:"code"`
	Message          string          `json:"message"`
	Mode             string          `json:"mode"`
	Reviewed         bool            `json:"reviewed"`
	CommandCount     int64           `json:"commandCount"`
}

type SessionForAccess struct {
	AssetId     string `json:"assetId"`
	Protocol    string `json:"protocol"`
	IP          string `json:"ip"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	AccessCount int64  `json:"accessCount"`
}
