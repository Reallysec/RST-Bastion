// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"strings"

	"next-terminal/server/common"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

var PasswordChangeLogService = new(passwordChangeLogService)

type passwordChangeLogService struct{}

// PasswordChange 一次改密的描述；不包含密码内容
type PasswordChange struct {
	Category    string
	Action      string
	TargetId    string
	TargetName  string
	AccountName string
	Fields      []string
	Operator    *model.User // 为空表示系统（命令行、计划任务）
	ClientIP    string
	Err         error
	// Secrets 本次请求中的密码等明文；失败原因里如果出现，写入前替换掉（错误信息可能原样带出输入）
	Secrets []string
}

// Record 写入改密日志。写入失败只记日志，不影响改密本身
func (s passwordChangeLogService) Record(c context.Context, p PasswordChange) {
	item := model.PasswordChangeLog{
		ID:          utils.UUID(),
		Category:    p.Category,
		Action:      p.Action,
		TargetId:    p.TargetId,
		TargetName:  p.TargetName,
		AccountName: p.AccountName,
		Fields:      strings.Join(p.Fields, ","),
		ClientIP:    p.ClientIP,
		Success:     p.Err == nil,
		Created:     common.NowJsonTime(),
	}
	if p.Operator != nil {
		item.OperatorId = p.Operator.ID
		item.OperatorName = p.Operator.Username
	}
	if p.Err != nil {
		item.Reason = p.Err.Error()
		for _, secret := range p.Secrets {
			if secret != "" {
				item.Reason = strings.ReplaceAll(item.Reason, secret, "******")
			}
		}
		if len([]rune(item.Reason)) > 300 {
			item.Reason = string([]rune(item.Reason)[:300])
		}
	}
	if err := repository.PasswordChangeLogRepository.Create(c, &item); err != nil {
		log.Warn("写入改密日志失败", log.NamedError("err", err))
	}
}

// SecretFields 请求中填写了（即要修改的）密钥字段；编辑时留空表示保持原值，"-" 是占位符
func SecretFields(password, privateKey, passphrase string) []string {
	var fields []string
	if password != "" && password != "-" {
		fields = append(fields, "password")
	}
	if privateKey != "" && privateKey != "-" {
		fields = append(fields, "private-key")
	}
	if passphrase != "" && passphrase != "-" {
		fields = append(fields, "passphrase")
	}
	return fields
}
