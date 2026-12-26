// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"fmt"
	"unicode/utf8"

	"next-terminal/server/common/orgctx"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
)

// 命令告警属于核心功能：命中告警规则的命令照常执行，并通知接收人

// CommandAlert 命中告警规则的命令已放行，发出通知
func CommandAlert(sessionId, userId, assetId, cmd string) {
	ctx := sessionOrgCtx(sessionId, assetId)
	receivers, err := commandAlertReceivers(ctx, assetId, userId)
	if err != nil {
		log.Error("确定告警接收人失败", log.NamedError("err", err))
		return
	}
	assetName := assetId
	if a, err := repository.AssetRepository.FindById(ctx, assetId); err == nil {
		assetName = a.Name
	}
	NotificationService.Notify(receivers, Message{
		Event:   EventCommandAlert,
		Title:   "命令告警",
		Content: fmt.Sprintf("%s 在 %s 上执行：%s", userDisplayName(ctx, userId), assetName, clipRunes(cmd, 200)),
		Link:    "/audit/command-logs",
		Data:    map[string]interface{}{"sessionId": sessionId, "assetId": assetId, "command": clipRunes(cmd, 4000)},
	})
}

// commandAlertReceivers 开通命令复核时按审批规则通知命令审批人，否则通知超级管理员。执行人自己不通知
func commandAlertReceivers(ctx context.Context, assetId, userId string) ([]string, error) {
	if CommandReviewAvailable() {
		return commandReviewer.AlertReceivers(ctx, assetId, userId)
	}
	if userId == SuperAdminID {
		return nil, nil
	}
	return []string{SuperAdminID}, nil
}

// sessionOrgCtx 命令复核、告警在会话所在组织内进行（会话查不到时取资产所在组织）
func sessionOrgCtx(sessionId, assetId string) context.Context {
	sys := orgctx.Background()
	if s, err := repository.SessionRepository.FindById(sys, sessionId); err == nil && s.OrgId != "" {
		return orgctx.WithOrg(context.Background(), s.OrgId)
	}
	if a, err := repository.AssetRepository.FindById(sys, assetId); err == nil {
		return orgctx.WithOrg(context.Background(), a.OrgId)
	}
	return orgctx.WithOrg(context.Background(), "")
}

// clipRunes 截断到 n 个字符（不加省略号：入库字段按长度限制截断）
func clipRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

func displayName(u *model.User) string {
	if u.Nickname != "" && u.Nickname != u.Username {
		return u.Nickname + "（" + u.Username + "）"
	}
	return u.Username
}

func userDisplayName(ctx context.Context, id string) string {
	u, err := repository.UserRepository.FindById(ctx, id)
	if err != nil {
		return id
	}
	return displayName(&u)
}
