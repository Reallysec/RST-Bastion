// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package i18n

// 原生客户端接入、文件分发与剧本：内置 SSH 输出与计划任务日志里的文字。
// 单独一个文件登记，避免与其他功能在 en.go 的同一处冲突；en.go 里已有的词条优先。
var enNative = map[string]string{
	// 原生客户端（内置 SSH）
	"该连接令牌只能用于文件传输（SFTP）":           "This connection token can only be used for file transfer (SFTP)",
	"原生客户端只支持交互式终端，请不要在命令行附带要执行的命令": "Native clients support interactive terminals only; don't pass a command on the command line",
	"请在「我的资产」签发用于文件传输（SFTP）的连接令牌":   "Issue a connection token for file transfer (SFTP) in My assets",
	"请先在个人中心登记多因素认证方式":              "Register a multi-factor authentication method in your profile first",
	"需要多因素认证：请通过二次验证后重新签发连接令牌":      "Multi-factor authentication is required; verify again and issue a new connection token",
	"登录策略要求审批，请经审批登录网页后重新签发连接令牌":    "Your login policy requires approval; sign in to the web console with approval and issue a new connection token",
	"签发该令牌的网页登录已退出或过期，请重新登录后签发":     "The web sign-in that issued this token has ended; sign in again and issue a new token",
	"连接令牌无效或已过期":                    "The connection token is invalid or has expired",
	"连接令牌的连接次数已用完，请重新签发":            "The connection token has no connections left; issue a new one",
	"一条令牌连接只能打开一个会话，请重新连接":          "A token connection can open only one session; reconnect",

	// 文件分发与剧本（计划任务日志）
	"已存在，跳过":       "Already exists, skipped",
	"已写入":          "Written",
	"SHA-256 校验通过": "SHA-256 verified",
	"执行脚本":         "Run script",
	"分发文件":         "Distribute files",
	"剧本「%s」：共 %d 台资产，成功 %d 台，失败 %d 台，耗时 %v": "Playbook \"%s\": %d assets, %d succeeded, %d failed, took %v",
	"%d 个文件分发失败":     "%d files failed to distribute",
	"连接失败":           "Connection failed",
	"资产上没有登录账号「%s」":  "The asset has no login account \"%s\"",
	"服务重启，执行中断":      "Interrupted by a service restart",
	"上一次执行尚未结束，本次跳过": "The previous run is still in progress; skipped",
	"剧本任务没有记录保存人，请由有「资产管理-接入」权限的管理员重新保存该任务": "The playbook job has no recorded owner; an administrator with the Assets - Access permission must save it again",
	"保存该剧本任务的管理员已不存在，请重新保存该任务":              "The administrator who saved this playbook job no longer exists; save the job again",
	"保存该剧本任务的管理员已停用，请重新保存该任务":               "The administrator who saved this playbook job is disabled; save the job again",
	"保存该剧本任务的管理员已没有「资产管理-接入」权限，请重新保存该任务":    "The administrator who saved this playbook job no longer has the Assets - Access permission; save the job again",
	"分发超时":       "Distribution timed out",
	"分发超时（%d 秒）": "Distribution timed out (%d s)",
}

func init() {
	for k, v := range enNative {
		if _, ok := en[k]; !ok {
			en[k] = v
		}
	}
}
