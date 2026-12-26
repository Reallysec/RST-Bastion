// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package nt

import (
	"next-terminal/server/common/guacamole"
)

const Token = "X-Auth-Token"

type Key string

const (
	DB Key = "db"

	SSH    = "ssh"
	RDP    = "rdp"
	VNC    = "vnc"
	Telnet = "telnet"
	K8s    = "kubernetes"

	AccessRuleAllow  = "allow"  // 允许访问
	AccessRuleReject = "reject" // 拒绝访问

	Custom     = "custom"      // 密码
	PrivateKey = "private-key" // 密钥

	JobStatusRunning        = "running"                // 计划任务运行状态
	JobStatusNotRunning     = "not-running"            // 计划任务未运行状态
	FuncCheckAssetStatusJob = "check-asset-status-job" // 检测资产是否在线
	FuncShellJob            = "shell-job"              // 执行Shell脚本
	JobModeSelf             = "self"                   // 本机
	JobModeAll              = "all"                    // 全部资产
	JobModeCustom           = "custom"                 // 自定义选择资产

	SshMode      = "ssh-mode"      // ssh模式
	MailHost     = "mail-host"     // 邮件服务器地址
	MailPort     = "mail-port"     // 邮件服务器端口
	MailUsername = "mail-username" // 邮件服务账号
	MailPassword = "mail-password" // 邮件服务密码

	NoConnect    = "no_connect"   // 会话状态：未连接
	Connecting   = "connecting"   // 会话状态：连接中
	Connected    = "connected"    // 会话状态：已连接
	Disconnected = "disconnected" // 会话状态：已断开连接

	Guacd    = "guacd"    // 接入模式：guacd
	Native   = "native"   // 接入模式：原生
	Terminal = "terminal" // 接入模式：终端

	TypeUser  = "user"  // 普通用户
	TypeAdmin = "admin" // 管理员

	SourceLocal = "local" // 本地账号（历史数据可能为空）
	SourceLdap  = "ldap"  // LDAP / AD 账号
	SourceOidc  = "oidc"  // OIDC 单点登录账号

	// 企业微信、钉钉、飞书登录（企业版）与 RADIUS 主认证
	SourceWecom    = "wecom"    // 企业微信
	SourceDingtalk = "dingtalk" // 钉钉
	SourceFeishu   = "feishu"   // 飞书 / Lark
	SourceRadius   = "radius"   // RADIUS 账号：密码向 RADIUS 服务器验证

	StatusEnabled  = "enabled"
	StatusDisabled = "disabled"

	SocksProxyEnable   = "socks-proxy-enable"
	SocksProxyHost     = "socks-proxy-host"
	SocksProxyPort     = "socks-proxy-port"
	SocksProxyUsername = "socks-proxy-username"
	SocksProxyPassword = "socks-proxy-password"

	LoginToken   = "login-token"
	AccessToken  = "access-token"
	ShareSession = "share-session"

	Anonymous = "anonymous"

	StorageLogActionRm       = "rm"       // 删除
	StorageLogActionUpload   = "upload"   // 上传
	StorageLogActionDownload = "download" // 下载
	StorageLogActionMkdir    = "mkdir"    // 创建文件夹
	StorageLogActionRename   = "rename"   // 重命名
	StorageLogActionEdit     = "edit"     // 在线编辑
)

var SSHParameterNames = []string{guacamole.FontName, guacamole.FontSize, guacamole.ColorScheme, guacamole.Backspace, guacamole.TerminalType, SshMode, SocksProxyEnable, SocksProxyHost, SocksProxyPort, SocksProxyUsername, SocksProxyPassword}
var RDPParameterNames = []string{guacamole.Domain, guacamole.RemoteApp, guacamole.RemoteAppDir, guacamole.RemoteAppArgs, guacamole.EnableDrive, guacamole.DrivePath, guacamole.ColorDepth, guacamole.ForceLossless, guacamole.PreConnectionId, guacamole.PreConnectionBlob, guacamole.VerifyCert, guacamole.CertFingerprints, guacamole.CertTofu, guacamole.Security}
var VNCParameterNames = []string{guacamole.ColorDepth, guacamole.Cursor, guacamole.SwapRedBlue, guacamole.DestHost, guacamole.DestPort}
var TelnetParameterNames = []string{guacamole.FontName, guacamole.FontSize, guacamole.ColorScheme, guacamole.Backspace, guacamole.TerminalType, guacamole.UsernameRegex, guacamole.PasswordRegex, guacamole.LoginSuccessRegex, guacamole.LoginFailureRegex}
var KubernetesParameterNames = []string{guacamole.FontName, guacamole.FontSize, guacamole.ColorScheme, guacamole.Backspace, guacamole.TerminalType, guacamole.Namespace, guacamole.Pod, guacamole.Container, guacamole.UesSSL, guacamole.ClientCert, guacamole.ClientKey, guacamole.CaCert, guacamole.IgnoreCert}

// SecretAttributeNames 是资产属性中的密钥类字段：接口不回显，编辑时留空表示保持原值
var SecretAttributeNames = []string{SocksProxyPassword, guacamole.ClientKey}

// 数据库访问：数据库类资产的协议、接入模式与资产属性
const (
	MySQL      = "mysql"
	PostgreSQL = "postgresql"
	Redis      = "redis"

	DbMode       = "db"        // 接入模式：网页 SQL 客户端
	DbNativeMode = "db-native" // 接入模式：原生客户端经数据库代理

	DbDatabase = "db-database" // 默认数据库（Redis 为库编号）
	DbTLS      = "db-tls"      // 连接数据库时的 TLS：空为不加密，require 加密不校验证书，verify 加密并校验证书
	// DbPublicKey MySQL 服务器的 RSA 公钥（PEM）。未校验证书时，需要完整认证的账号用它加密密码（不向服务器索取公钥）
	DbPublicKey = "db-public-key"
	// DbAllowMD5 PostgreSQL 允许在未加密的连接上使用 MD5 密码认证（默认不允许，见 docs/DATABASE_ACCESS.md）
	DbAllowMD5 = "db-allow-md5"
)

var DatabaseParameterNames = []string{DbDatabase, DbTLS, DbPublicKey, DbAllowMD5}

// IsDatabase 是否数据库类协议
func IsDatabase(protocol string) bool {
	return protocol == MySQL || protocol == PostgreSQL || protocol == Redis
}
