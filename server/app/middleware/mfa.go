// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package middleware

// 企业微信、钉钉、飞书登录与多因素认证登录第二步的匿名接口（路由模板）
func init() {
	for _, p := range []string{
		"/login/options", "/login/mfa", "/login/mfa/sms", "/login/mfa/webauthn", "/login/passkey/begin", "/login/passkey/finish",
		"/sso/:provider/authorize", "/sso/:provider/callback", "/sso/exchange",
	} {
		anonymousPaths[p] = struct{}{}
	}
}

// mfaSetupRoutes 管理员要求多因素认证、但还没有可用验证方式的账号仍可访问的接口：读取账号信息、登记验证方式、退出
var mfaSetupRoutes = map[string]bool{
	"/account/info":                     true,
	"/account/logout":                   true,
	"/account/change-password":          true,
	"/account/mfa":                      true,
	"/account/reload-totp":              true,
	"/account/confirm-totp":             true,
	"/account/webauthn/register/begin":  true,
	"/account/webauthn/register/finish": true,
	"/account/phone/code":               true,
	"/account/phone":                    true,
}
