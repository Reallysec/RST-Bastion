// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"errors"

	"next-terminal/server/model"
)

// resolveAccountType 检查提交的账号类型。没有提交时为资产现在的类型（保存时零值不会写入数据库），
// existing 为 nil 表示新建
func resolveAccountType(accountType string, existing *model.Asset) (string, error) {
	if accountType == "" && existing != nil {
		accountType = existing.AccountType
		if accountType == "" && hasSecret(existing.PrivateKey) && !hasSecret(existing.Password) {
			accountType = "private-key"
		}
	}
	switch accountType {
	case "":
		return "custom", nil
	case "custom", "private-key", "credential":
		return accountType, nil
	}
	return "", errors.New("未知的账号类型")
}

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
