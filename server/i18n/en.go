// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package i18n

// en 中文原文 → 英文。带 %s 的键是 fmt 格式串，两边的参数个数和顺序必须一致（i18n_test.go 会检查）。
var en = map[string]string{
	// 内置 SSH：登录
	"您输入的账户或密码不正确.":           "Incorrect username or password.",
	"该账户已停用.":                 "This account is disabled.",
	"密码已过期或需要修改，请先登录网页修改密码。":  "Your password has expired or must be changed. Sign in to the web console to change it first.",
	"公钥认证成功":                  "Public key authentication succeeded",
	"非常抱歉，您当前使用的IP地址不允许进行登录。": "Sorry, sign-in is not allowed from your current IP address.",
	"非常抱歉，当前时段不允许您进行登录。":      "Sorry, you are not allowed to sign in at this time.",
	"请输入双因素认证授权码":             "Enter your two-factor authentication code",
	"双因素认证授权码必须为6个数字":         "The two-factor authentication code must be 6 digits",
	"登录失败次数过多，请等待5分钟后再试":      "Too many failed attempts. Wait 5 minutes and try again",
	"您输入的双因素认证授权码不匹配":         "The two-factor authentication code is incorrect",

	// 内置 SSH：多因素认证（短信、RADIUS）
	"管理员要求开启多因素认证，请先登录网页完成设置。":             "Your administrator requires multi-factor authentication. Sign in to the web console to set it up first.",
	"该账号只能使用通行密钥验证，请通过网页登录。":               "This account can only verify with a passkey. Sign in through the web console.",
	"管理员要求多因素认证，单点登录账号不能使用内置 SSH，请通过网页访问。": "Your administrator requires multi-factor authentication. Single sign-on accounts cannot use the built-in SSH; use the web console.",
	"身份验证器":       "Authenticator app",
	"RADIUS 动态口令": "RADIUS one-time password",
	"短信验证码":       "SMS code",
	"请选择验证方式":     "Choose a verification method",
	"验证码已发送至 %s":  "Code sent to %s",
	"请输入动态口令":     "Enter your one-time password",
	"请输入短信验证码":    "Enter the SMS code",
	"请输入验证码":      "Enter the code",

	// 内置 SSH：菜单
	"欢迎使用 %s，请选择您要使用的功能": "Welcome to %s. Choose what you want to do",
	"我的资产":         "My assets",
	"退出系统":         "Exit",
	"未找到对应资产":      "Asset not found",
	"返回上级菜单":       "Back",
	"这里是返回上级菜单的选项": "Return to the previous menu",
	"详细信息":         "Details",
	"名称:":          "Name:",
	"标签:":          "Tags:",
	"备注:":          "Description:",
	"请选择您要访问的资产":   "Choose an asset to access",
	"请选择登录账号":      "Choose an account to sign in with",

	// 内置 SSH：接入资产
	"您没有权限访问此资产":    "You don't have permission to access this asset",
	"您在该资产上没有可用的账号": "You have no available account on this asset",
	"获取接入网关失败":      "Failed to get the gateway",
	"开启SSH隧道失败":     "Failed to open the SSH tunnel",
	"读取命令过滤器失败":     "Failed to read the command filter",
	"读取命令过滤规则失败":    "Failed to read the command filter rules",

	// 内置 SSH 接入时服务层可能返回的报错（经 Msg 翻译）
	"资产不存在":           "Asset not found",
	"账号不存在":           "Account not found",
	"默认账号":            "Default account",
	"授权凭证不存在":         "Credential not found",
	"账号引用的授权凭证不存在":    "The credential referenced by the account doesn't exist",
	"您没有权限使用此账号登录该资产": "You don't have permission to sign in to this asset with this account",
	"录像目录所在磁盘剩余空间不足（%d MB），请清理历史录像或扩容后再接入": "Not enough free disk space for recordings (%d MB). Clean up old recordings or expand the disk, then connect again",
	"目标主机的 SSH 主机密钥与首次连接时记录的不一致，可能遭到中间人攻击，已拒绝连接。如确认目标机已重装或更换了密钥，请管理员在资产或接入网关的操作菜单「主机密钥」中核对后重置": "The target's SSH host key doesn't match the one recorded on first connection, which may indicate a man-in-the-middle attack. The connection was refused. If the target was reinstalled or its key was changed, ask an admin to check and reset it under \"Host key\" in the asset's or gateway's action menu",

	// 授权限制（计划任务日志、内置 SSH）
	"「%s」需要专业版授权，%s": "\"%s\" requires a Professional license. %s",
	"「%s」需要企业版授权，%s": "\"%s\" requires an Enterprise license. %s",
	"接入网关":           "Gateways",
	"计划任务":           "Scheduled jobs",
	"当前授权未包含该功能":     "The current license doesn't include this feature",
	"当前授权已过期":        "The current license has expired",
	"当前授权已被吊销":       "The current license has been revoked",
	"当前授权未生效":        "The current license is not in effect",
	"授权已过期":          "The license has expired",
	"授权已被吊销":         "The license has been revoked",
	"强制下线":           "Force sign-out",
	"授权尚未生效":         "The license isn't active yet",
	"激活会话已过期，请检查与授权服务器的网络连接":      "The activation session has expired. Check the network connection to the license server",
	"系统时间早于上次记录的时间，疑似被回拨，请校正系统时间": "The system time is earlier than the last recorded time and may have been set back. Correct the system time",
	"当前为免费版": "You're on the free edition",

	// 计划任务日志（按写入时的系统语言保存）
	"未执行": "Not run",
	"共 %d 项，成功 %d 项，失败 %d 项，耗时 %v":                "%d items: %d succeeded, %d failed, took %v",
	"资产「%v」Shell执行失败，查询数据异常「%v」":                  "Asset \"%v\": shell execution failed, error querying data \"%v\"",
	"资产「%v」Shell执行失败，查询授权凭证数据异常「%v」":              "Asset \"%v\": shell execution failed, error querying credential \"%v\"",
	"资产「%v」Shell执行失败，请检查资产所关联接入网关是否存在，耗时「%v」":     "Asset \"%v\": shell execution failed. Check that the asset's gateway exists. Took %v",
	"资产「%v」Shell执行失败，错误内容为：「%v」，耗时「%v」":           "Asset \"%v\": shell execution failed: \"%v\". Took %v",
	"资产「%v」Shell执行成功，返回值「%v」，耗时「%v」":              "Asset \"%v\": shell execution succeeded, output \"%v\". Took %v",
	"命令执行失败，错误内容为：「%v」，耗时「%v」":                    "Command failed: \"%v\". Took %v",
	"命令执行成功，stdout 返回值「%v」，stderr 返回值「%v」，耗时「%v」": "Command succeeded. stdout \"%v\", stderr \"%v\". Took %v",
	"资产「%v」存活状态检测完成，存活「%v」，耗时「%v」":                "Asset \"%v\": status check finished, reachable %v. Took %v",
	"资产「%v」存活状态检测完成，存活「%v」，耗时「%v」，原因： %v":         "Asset \"%v\": status check finished, reachable %v. Took %v. Reason: %v",

	// 终端里的提示（内置 SSH 和网页终端共用）
	"当前会话不允许使用 rz/sz 传输文件，请按 Ctrl+C 结束。": "File transfer with rz/sz is not allowed in this session. Press Ctrl+C to exit.",
	"命令已被拦截：%s（命中命令过滤规则）":                "Command blocked: %s (matched a command filter rule)",
	"（关闭回显时调出的历史命令）":                     "(a history command recalled with echo off)",

	// 命令复核、登录审批（内置 SSH 和网页终端）
	"命令需要复核，正在等待审批：%s":  "This command needs review. Waiting for approval: %s",
	"（按 Ctrl+C 取消）":     " (press Ctrl+C to cancel)",
	"命令复核已通过，开始执行":      "Command approved. Running it now",
	"命令复核被驳回，未执行":       "Command rejected. It was not run",
	"命令复核超时，未执行":        "Command review timed out. It was not run",
	"已取消，命令未执行":         "Canceled. The command was not run",
	"命令复核失败，未执行":        "Command review failed. It was not run",
	"登录需要审批，正在等待审批人处理…": "Sign-in requires approval. Waiting for an approver…",
	"登录审批已通过":           "Sign-in approved",

	// 操作日志导出（CSV）
	"时间":    "Time",
	"用户名":   "Username",
	"昵称":    "Nickname",
	"来源 IP": "Source IP",
	"操作":    "Action",
	"请求":    "Request",
	"参数":    "Parameters",
	"结果":    "Result",
	"失败原因":  "Failure reason",
	"成功":    "Succeeded",
	"失败":    "Failed",

	// 改密日志导出（CSV）
	"类别":     "Category",
	"方式":     "Method",
	"对象":     "Target",
	"账号":     "Account",
	"修改内容":   "Changed",
	"操作人":    "Operator",
	"用户密码":   "User password",
	"资产账号":   "Asset account",
	"系统":     "System",
	"自助修改":   "Self-service",
	"强制修改":   "Required change",
	"管理员重置":  "Admin reset",
	"命令行重置":  "Command-line reset",
	"编辑资产":   "Asset edit",
	"编辑资产账号": "Asset account edit",
	"编辑授权凭证": "Credential edit",
	"自动改密":   "Automatic rotation",
	"密码":     "Password",
	"私钥":     "Private key",
	"私钥口令":   "Private key passphrase",

	// 邮件
	"%s 注册通知": "%s account created",
	"您好，%s。\n管理员为你开通了账户，账号：%s\n初始密码请向管理员获取，登录后请立即修改。\n": "Hello %s,\nAn administrator has created an account for you. Username: %s\nGet your initial password from your administrator and change it right after signing in.\n",
	"密码修改通知": "Password reset notice",
	"您好，%s。\n管理员已重置您的登录密码，请向管理员获取新密码并在登录后立即修改。\n": "Hello %s,\nAn administrator has reset your password. Get the new password from your administrator and change it right after signing in.\n",
}
