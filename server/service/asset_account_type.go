// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import "next-terminal/server/model"

// normalizeCustomAccount 自定义密码类型只用用户名和密码，其余字段写占位符 "-"：
// 更新时零值不会写入数据库，留空会残留切换类型之前的私钥等
func normalizeCustomAccount(a *model.Asset) {
	a.PrivateKey = "-"
	a.Passphrase = "-"
	a.CredentialId = "-"
	if a.Username == "" {
		a.Username = "-"
	}
	if a.Password == "" {
		a.Password = "-"
	}
}
