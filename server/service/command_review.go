// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"sync"

	"next-terminal/server/license"
)

// CommandReviewer 命令复核的实现，由企业版登记。没有登记时命中复核规则的命令一律拒绝
type CommandReviewer interface {
	// ReviewCommand 创建复核工单并等待结果，参数与返回值见 ReviewCommandFrom
	ReviewCommand(ctx context.Context, source, sessionId, userId, assetId, cmd, typed string, started func(ticketId string)) string
	// Withdraw 撤回等待中的复核
	Withdraw(ticketId string)
	// MarkNotExecuted 复核已通过但命令没有执行，记下原因
	MarkNotExecuted(ticketId, reason string)
	// AlertReceivers 命令告警的接收人
	AlertReceivers(ctx context.Context, assetId, userId string) ([]string, error)
}

var commandReviewer CommandReviewer

// SetCommandReviewer 登记命令复核的实现，只能在 init 阶段调用
func SetCommandReviewer(r CommandReviewer) { commandReviewer = r }

// CommandReviewAvailable 命令复核是否可用：企业版已登记实现，并且授权有效
func CommandReviewAvailable() bool {
	return commandReviewer != nil && requireFeature(license.FeatureCommandReview) == nil
}

// 命令复核的来源：频率与并发限制按来源分别计算（终端的交互命令与数据库的语句、预备语句的每次执行互不挤占）
const (
	ReviewSourceTerminal = "terminal"
	ReviewSourceDatabase = "db"
)

// ReviewCommand 命中复核规则的命令：创建复核工单并等待结果（通过、驳回、超时、取消）。
// started 在工单创建后调用（用于登记可撤回的工单）；无法创建工单（如没有审批人、超过频率限制）时按驳回处理。
// ctx 结束（会话关闭）时撤回工单。等待期间会话不算空闲（审批可能需要几分钟，空闲断开会让通过的命令无处执行）。
// typed 为与 cmd 不同的键入内容（相同时为空），一并给审批人看。
func ReviewCommand(ctx context.Context, sessionId, userId, assetId, cmd, typed string, started func(ticketId string)) string {
	return ReviewCommandFrom(ctx, ReviewSourceTerminal, sessionId, userId, assetId, cmd, typed, started)
}

// ReviewCommandFrom 同 ReviewCommand，source 为来源（见 ReviewSourceTerminal）。复核不可用时不等待，返回空串（未执行）
func ReviewCommandFrom(ctx context.Context, source, sessionId, userId, assetId, cmd, typed string, started func(ticketId string)) string {
	if !CommandReviewAvailable() {
		return ""
	}
	return commandReviewer.ReviewCommand(ctx, source, sessionId, userId, assetId, cmd, typed, started)
}

// WithdrawCommandReview 撤回等待中的复核
func WithdrawCommandReview(ticketId string) {
	if commandReviewer != nil {
		commandReviewer.Withdraw(ticketId)
	}
}

// MarkReviewNotExecuted 复核已通过但命令没有执行，在工单上记下原因
func MarkReviewNotExecuted(ticketId, reason string) {
	if commandReviewer != nil {
		commandReviewer.MarkNotExecuted(ticketId, reason)
	}
}

// reviewTypists 会话 ID -> 当前行的输入者，由共享会话的终端在提交复核前登记（见 SetCommandReviewTypists）
var reviewTypists sync.Map

// SetCommandReviewTypists 登记会话里即将提交复核的那一行由哪些用户输入（共享会话中可能不止申请人），
// 下一次为该会话创建复核工单时记到工单上，并把他们排除在审批人之外。ids 为空时清除
func SetCommandReviewTypists(sessionId string, ids []string) {
	if len(ids) == 0 {
		reviewTypists.Delete(sessionId)
		return
	}
	reviewTypists.Store(sessionId, append([]string(nil), ids...))
}

// requireFeature 检查专业版授权（测试中替换）
var requireFeature = license.Require

// SetFeatureCheckForTest 测试中替换企业功能的授权检查（其他包的测试用），返回恢复函数
func SetFeatureCheckForTest(f func(feature string) error) (restore func()) {
	old := requireFeature
	requireFeature = f
	return func() { requireFeature = old }
}
