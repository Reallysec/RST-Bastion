// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dto

import "next-terminal/server/common"

type SessionCommandForPage struct {
	ID        string          `json:"id"`
	SessionId string          `json:"sessionId"`
	UserId    string          `json:"userId"`
	UserName  string          `json:"userName"`
	AssetId   string          `json:"assetId"`
	AssetName string          `json:"assetName"`
	Username  string          `json:"username"` // 登录资产使用的账号
	ClientIP  string          `json:"clientIp"`
	Command   string          `json:"command"`
	Blocked   bool            `json:"blocked"` // 被命令过滤拦截、未执行
	Review    string          `json:"review"`  // 复核与告警的结果，见 model.SessionCommand
	Created   common.JsonTime `json:"created"`
}
