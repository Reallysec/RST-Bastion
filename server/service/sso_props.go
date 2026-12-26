// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

// 单点登录的配置项名称。登录流程在企业版里（oidc_ee.go、cnidp_ee.go）；名称、加密与“密钥不回显”的登记留在核心：
// 从企业版换到社区版后，库里仍有这些密钥，读取设置、更换加密密钥时必须照样处理

// OIDC 配置项（系统设置）
const (
	PropOidcEnable        = "enable-oidc"
	PropOidcIssuer        = "oidc-issuer"
	PropOidcClientID      = "oidc-client-id"
	PropOidcClientSecret  = "oidc-client-secret"
	PropOidcScopes        = "oidc-scopes"
	PropOidcClaimUsername = "oidc-claim-username"
	PropOidcClaimNickname = "oidc-claim-nickname"
	PropOidcClaimEmail    = "oidc-claim-email"
	PropOidcButtonLabel   = "oidc-button-label"
	PropOidcJIT           = "oidc-jit"
)

// 企业微信配置项
const (
	PropWecomEnable      = "enable-wecom"
	PropWecomCorpID      = "wecom-corp-id"
	PropWecomAgentID     = "wecom-agent-id"
	PropWecomSecret      = "wecom-secret"
	PropWecomButtonLabel = "wecom-button-label"
	PropWecomJIT         = "wecom-jit"
	PropWecomAuthURL     = "wecom-auth-url"
	PropWecomAPIURL      = "wecom-api-url"
)

// 钉钉配置项
const (
	PropDingtalkEnable       = "enable-dingtalk"
	PropDingtalkClientID     = "dingtalk-client-id"
	PropDingtalkClientSecret = "dingtalk-client-secret"
	PropDingtalkCorpID       = "dingtalk-corp-id"
	PropDingtalkButtonLabel  = "dingtalk-button-label"
	PropDingtalkJIT          = "dingtalk-jit"
	PropDingtalkAuthURL      = "dingtalk-auth-url"
	PropDingtalkAPIURL       = "dingtalk-api-url"
)

// 飞书配置项
const (
	PropFeishuEnable      = "enable-feishu"
	PropFeishuAppID       = "feishu-app-id"
	PropFeishuAppSecret   = "feishu-app-secret"
	PropFeishuTenantKey   = "feishu-tenant-key"
	PropFeishuButtonLabel = "feishu-button-label"
	PropFeishuJIT         = "feishu-jit"
	PropFeishuAuthURL     = "feishu-auth-url"
	PropFeishuAPIURL      = "feishu-api-url"
)

// CnSecretProperties 各平台加密存储的密钥
func CnSecretProperties() []string {
	return []string{PropWecomSecret, PropDingtalkClientSecret, PropFeishuAppSecret}
}

// CnEnableProperties 各平台的启用开关
func CnEnableProperties() []string {
	return []string{PropWecomEnable, PropDingtalkEnable, PropFeishuEnable}
}

// CnSecretTargets 密钥会发往的地址与身份：这些项变了而密钥留空时必须重新填写，否则旧密钥会发往新地址
func CnSecretTargets() map[string][]string {
	return map[string][]string{
		PropWecomSecret:          {PropWecomCorpID, PropWecomAPIURL},
		PropDingtalkClientSecret: {PropDingtalkClientID, PropDingtalkAPIURL},
		PropFeishuAppSecret:      {PropFeishuAppID, PropFeishuAPIURL},
	}
}

func init() {
	registerEncryptedProperties(CnSecretProperties()...)
	// 与 LDAP / OIDC 一样，首次登录自动创建账号默认开启
	for _, k := range []string{PropWecomJIT, PropDingtalkJIT, PropFeishuJIT} {
		defaultProperties[k] = "true"
	}
}
