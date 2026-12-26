// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package i18n

// enSharing 命令复核通过、但执行前的检查未通过时输出到终端的提示（网页终端与内置 SSH，含共享会话的加入者）
var enSharing = map[string]string{
	"复核已通过，但等待期间已取消或会话已结束，命令未执行":    "Review approved, but the wait was canceled or the session ended; command not run",
	"复核已通过，但「命令复核」授权已失效，命令未执行":      "Review approved, but the command review license is no longer in effect; command not run",
	"复核已通过，但资产授权已失效，命令未执行":          "Review approved, but the asset authorization is no longer valid; command not run",
	"复核已通过，但提交命令的加入者已失去操作权，命令未执行":   "Review approved, but the joiner who submitted it no longer has control; command not run",
	"复核已通过，但提交命令的加入者的资产授权已失效，命令未执行": "Review approved, but the joiner who submitted it is no longer authorized for this asset; command not run",
}

func init() {
	for k, v := range enSharing {
		if _, ok := en[k]; !ok {
			en[k] = v
		}
	}
}
