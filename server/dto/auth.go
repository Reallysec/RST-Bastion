// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dto

import "next-terminal/server/model"

type Authorization struct {
	Token    string
	Remember bool
	Type     string // LoginToken: 登录令牌, AccessToken: 授权令牌, ShareSession: 会话分享, AccessSession: 只允许访问特定的会话
	User     *model.User
	Roles    []string
	// ReviewTicketId 经登录审批（工单通过）建立的登录会话对应的审批工单，未经审批为空。
	// 原生客户端连接令牌连接时按此判断登录会话是否满足“需要审批”的登录策略
	ReviewTicketId string
}

type LoginAccount struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Remember bool   `json:"remember"`
	TOTP     string `json:"totp"`
}

type ConfirmTOTP struct {
	Secret string `json:"secret"`
	TOTP   string `json:"totp"`
	// 开启或重新绑定双因素认证都需要验证登录密码
	Password string `json:"password"`
}

type ChangePassword struct {
	NewPassword string `json:"newPassword"`
	OldPassword string `json:"oldPassword"`
}
