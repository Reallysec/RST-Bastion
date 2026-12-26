// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// UpgradeLog 在线更新的审计记录：检查更新、上传离线包、发起升级、升级结果，以及服务启动时发现的版本变化。
// result 行就是「更新记录」里的一次更新。
// 升级助手在宿主机上运行、不连数据库，结果由服务端读取 status.json 后补记（见 api/upgrade.go）。
type UpgradeLog struct {
	ID          string          `gorm:"primary_key,type:varchar(36)" json:"id"`
	Action      string          `gorm:"index,type:varchar(20)" json:"action"` // check / upload / start / result / version
	Source      string          `gorm:"type:varchar(10)" json:"source"`       // online / offline / cli
	FromVersion string          `gorm:"type:varchar(64)" json:"fromVersion"`
	ToVersion   string          `gorm:"type:varchar(64)" json:"toVersion"`
	Result      string          `gorm:"type:varchar(32)" json:"result"` // 发起类为 ok；结果类为任务状态；version 类为 pending 表示更新提示还没有人确认
	Detail      string          `gorm:"type:text" json:"detail"`
	Username    string          `gorm:"type:varchar(200)" json:"username"`
	ClientIP    string          `gorm:"type:varchar(64)" json:"clientIp"`
	JobID       string          `gorm:"index;type:varchar(36)" json:"-"` // start / result：升级任务编号
	Notes       string          `json:"-"`                               // start / result：这次更新包含的说明（[]release.Note 的 JSON）
	Created     common.JsonTime `gorm:"index" json:"created"`
}

func (UpgradeLog) TableName() string {
	return "upgrade_logs"
}
