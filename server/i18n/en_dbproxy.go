// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package i18n

// enDbproxy 数据库代理直接输出给原生客户端（mysql、psql、redis-cli）和实时监控的文字
var enDbproxy = map[string]string{
	"令牌无效或已过期":                   "invalid or expired token",
	"语句已被拦截（命中命令过滤规则）":           "Statement blocked (matched a command filter rule)",
	"数据库代理不支持复制连接":               "The database proxy does not support replication connections",
	"数据库代理不支持函数调用协议":             "The database proxy does not support the function call protocol",
	"数据库代理不支持 %s 命令":             "The database proxy does not support the %s command",
	"数据库代理不支持该命令（%s）":            "The database proxy does not support this command (%s)",
	"已通过堡垒机认证，不能切换账号":            "Already authenticated by the bastion; switching accounts is not allowed",
	"请使用 AUTH <令牌用户名> <令牌密码>":    "Use AUTH <token username> <token password>",
	"连接数据库失败":                    "Failed to connect to the database",
	"数据库不支持 TLS 连接":              "The database does not support TLS",
	"Redis 的默认数据库必须是库编号（0、1、2…）": "The default Redis database must be a database number (0, 1, 2, ...)",
	"命令格式错误":                     "Malformed command",
	"已拦截":                        "Blocked",
	"错误":                         "Error",
	"%d 行":                       "%d rows",
	"密码已过期或需要修改，请先登录网页修改密码。":     "Your password has expired or must be changed. Sign in to the web console to change it first.",
	"命令过滤规则生效时每次只能执行一条语句":        "Only one statement per request is allowed while command filter rules apply",
	"语句写法无法确定，已拒绝":               "Ambiguous statement rejected",
	"语句中含有空字符":                   "the statement contains a NUL character",
	"-- 后面紧跟非 ASCII 字符":          "a non-ASCII character follows --",
	"可执行注释里的引号或注释跨过了 */":         "a quote or comment inside an executable comment spans */",
	"$ 紧跟在标识符或数字之后":              "$ directly follows an identifier or number",
	"只能把字符集切换为 utf8mb4、utf8mb3、utf8、latin1、ascii 或 binary": "The character set can only be changed to utf8mb4, utf8mb3, utf8, latin1, ascii or binary",
	"不支持客户端使用的字符集，请使用 utf8mb4":                             "The client character set is not supported; use utf8mb4",
	"数据库代理不支持多语句模式":                                        "The database proxy does not support multi-statement mode",
	"授权策略不允许下载（导出），不能使用客户端连接":                              "The authorization strategy does not allow download (export), so database clients cannot be used",
	"数据库代理要求使用 TLS 连接":                                     "The database proxy requires TLS",
	"连接数据库失败，详情请联系管理员查看会话记录":                               "Failed to connect to the database; ask an administrator to check the session record for details",
	"语句需要复核，但「命令复核」未开通，已拦截":                                "This statement needs review, but command review is not licensed. Blocked",
	"语句复核被驳回，未执行":                                          "Statement review was rejected; not executed",
	"语句复核超时，未执行":                                           "Statement review timed out; not executed",
	"已取消，语句未执行":                                            "Canceled; statement not executed",
	"没有可用的审批人，语句未执行":                                       "No approver is available; statement not executed",
	"语句复核失败，未执行":                                           "Statement review failed; not executed",
	"语句写法依赖服务端设置，不能提交复核，已拦截":                               "The statement depends on server settings and cannot be submitted for review. Blocked",
	"语句过长，审批人无法完整查看，不能提交复核，已拦截":                            "The statement is too long for an approver to review in full. Blocked",
	"语句含有控制字符，不能提交复核，已拦截":                                  "The statement contains control characters and cannot be submitted for review. Blocked",
	"语句为空，已拦截":                                             "Empty statement. Blocked",
	"等待复核期间客户端发来的数据过多，已取消，语句未执行":                           "The client sent too much data while waiting for review. Canceled; statement not executed",
	"语句的引号外含有不可见的空白或填充字符，不能提交复核，已拦截":                       "The statement contains invisible whitespace or filler characters outside quotes and cannot be submitted for review. Blocked",
	"通过 SQL 的 PREPARE 预备需要复核的语句不受支持（之后的 EXECUTE 无法对应到审批过的内容），已拦截；请直接执行语句": "Preparing a statement that needs review with SQL PREPARE is not supported (a later EXECUTE cannot be tied to what was approved). Blocked; run the statement directly",
	"需要逐次复核的预备语句不能用 SQL 的 EXECUTE 执行，已拦截":                                 "A prepared statement that needs review for each execution cannot be run with SQL EXECUTE. Blocked",
	"预备语句的参数格式无法解析，已拦截":                                                   "The prepared statement parameters could not be parsed. Blocked",
	"参数以长数据方式（COM_STMT_SEND_LONG_DATA）发送，审批人无法查看，已拦截":                     "A parameter was sent as long data (COM_STMT_SEND_LONG_DATA) and cannot be shown to the approver. Blocked",
	"预备语句过多，请先关闭不再使用的预备语句":                                                "Too many prepared statements. Close the ones you no longer use first",
	"预备语句不存在": "The prepared statement does not exist",
	"复核已通过，但「命令复核」授权已失效，语句未执行":     "Review approved, but the command review license is no longer in effect; statement not executed",
	"复核已通过，但资产授权已失效，语句未执行":         "Review approved, but your authorization for this asset is no longer valid; statement not executed",
	"等待复核的语句过多，请等已提交的复核处理后再试":      "Too many statements are waiting for review. Try again after the submitted reviews are handled",
	"提交复核过于频繁，请稍后再试":               "Too many review requests. Try again later",
	"语句过长，审批人无法看到完整内容，未提交复核，语句未执行": "The statement is too long for an approver to see in full. It was not submitted for review and was not run",
	"事务中有命令被拦截，整个事务已放弃，未执行":        "A command in the transaction was blocked; the whole transaction was discarded and not executed",
	"登录策略要求审批，请经审批登录网页后重新签发连接令牌":   "Your login policy requires approval; sign in to the web console with approval and issue a new connection token",
	"签发该令牌的网页登录已退出或过期，请重新登录后签发":    "The web sign-in that issued this token has ended; sign in again and issue a new token",
	"请先在个人中心登记多因素认证方式":             "Register a multi-factor authentication method in your profile first",
	"需要多因素认证：请通过二次验证后重新签发连接令牌":     "Multi-factor authentication is required; verify again and issue a new connection token",
	"登录凭证已变更或网页登录已退出，连接已断开":        "Your credentials changed or the web sign-in ended; the connection was closed",
}

func init() {
	for k, v := range enDbproxy {
		if _, ok := en[k]; !ok {
			en[k] = v
		}
	}
}
