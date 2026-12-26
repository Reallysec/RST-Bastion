// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

// 原生客户端接入；文件分发与剧本在菜单、授权页里的名称
const en: Record<string, string> = {
  // 授权
  "文件分发与剧本": "File distribution and playbooks",
  "批量分发文件、按步骤执行脚本": "Distribute files in bulk and run scripts step by step",

  // 菜单与操作名
  "文件分发": "File distribution",
  "上传文件": "Upload files",
  "删除文件": "Delete file",
  "分发": "Distribute",
  "剧本": "Playbooks",
  "新建剧本": "New playbook",
  "修改剧本": "Edit playbook",
  "删除剧本": "Delete playbook",
  "执行剧本": "Run playbook",

  // 原生客户端
  "原生客户端": "Native client",
  "用途": "Purpose",
  "终端（SSH）": "Terminal (SSH)",
  "文件（SFTP）": "Files (SFTP)",
  "生成连接令牌": "Generate connection token",
  "签发失败": "Failed to issue token",
  "口令": "Secret",
  "复制{label}": "Copy {label}",
  "复制失败，请手动选择复制": "Copy failed; select the text and copy it manually",
  "{m}:{s} 后过期": "Expires in {m}:{s}",
  "最多 {n} 次连接": "Up to {n} connections",
  "用本机客户端打开": "Open in local client",
  "作废": "Revoke",
  "完成": "Done",
  "连接令牌已作废": "Connection token revoked",
  "您在该资产上没有可用的账号": "You have no usable account on this asset",
  "内置 SSH 服务未启用，不能使用原生客户端接入": "The built-in SSH service is disabled, so native clients can't connect",

  // 文件分发
  "分发文件": "Distribute files",
  "高级": "Advanced",
  "属主": "Owner",
  "已存在时": "If it exists",
  "覆盖": "Overwrite",
  "跳过": "Skip",

  // 剧本
  "执行脚本": "Run script",
  "步骤": "Steps",
  "步骤类型": "Step type",
  "脚本": "Script",
  "超时": "Timeout",
  "秒": "s",
  "失败后继续": "Continue on failure",

  // 执行记录
  "执行中": "Running",
  "等待": "Pending",

  // 系统设置
  "待分发文件总量上限": "File distribution storage limit",

  // 后端提示
  "原生客户端只支持 SSH 资产": "Native clients support SSH assets only",
  "原生客户端连接令牌只能在网页登录后签发": "Connection tokens can only be issued after signing in to the web console",
  "不支持的连接方式": "Unsupported connection type",
  "请先在个人中心登记多因素认证方式": "Register a multi-factor authentication method in your profile first",
  "需要多因素认证：请通过二次验证后重新签发连接令牌": "Multi-factor authentication is required; verify again and issue a new connection token",
  "登录策略要求审批，请经审批登录网页后重新签发连接令牌": "Your login policy requires approval; sign in to the web console with approval and issue a new connection token",
  "签发该令牌的网页登录已退出或过期，请重新登录后签发": "The web sign-in that issued this token has ended; sign in again and issue a new token",
  "连接令牌无效或已过期": "The connection token is invalid or has expired",
  "该连接令牌只能用于文件传输（SFTP）": "This connection token can only be used for file transfer (SFTP)",
  "请在「我的资产」签发用于文件传输（SFTP）的连接令牌": "Issue a connection token for file transfer (SFTP) in My assets",
  "原生客户端只支持交互式终端，请不要在命令行附带要执行的命令":
    "Native clients support interactive terminals only; don't pass a command on the command line",
  "文件不存在": "File not found",
  "脚本执行超时": "Script timed out",
  "已写入": "Written",
  "校验失败": "Verification failed",
  "未执行": "Not run",

  // 修复：连接令牌、文件日志、分发限制
  "连接令牌的连接次数已用完，请重新签发": "The connection token has no connections left; issue a new one",
  "一条令牌连接只能打开一个会话，请重新连接": "A token connection can open only one session; reconnect",
  "用户名不能是 rst_ 加 16 位十六进制（保留给原生客户端连接令牌）": "Usernames can't be rst_ followed by 16 hex digits (reserved for native client connection tokens)",
  "修改属性": "Change attributes",
  "创建链接": "Create link",
}

export default en
