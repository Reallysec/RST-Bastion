// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"fmt"
	"strings"

	"next-terminal/server/license"
	"next-terminal/server/repository"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
)

type PropertyApi struct{}

// secretProperties 不回显给浏览器的配置项：只返回是否已设置（xxxSet），提交空值表示保持原值
var secretProperties = []string{"mail-password", service.PropLdapBindPassword, service.PropOidcClientSecret,
	service.PropNotifyWebhookURL, service.PropNotifyWebhookSecret}

// secretTargets 密钥会发往的服务器地址。地址变了而密钥留空时，沿用的旧密钥会发往新地址，必须重新填写
var secretTargets = []struct {
	secret  string
	targets []string
	message string
}{
	{"mail-password", []string{"mail-host", "mail-port"}, "邮件服务器地址已变更，请重新填写邮件密码"},
	{service.PropLdapBindPassword, []string{service.PropLdapURL, service.PropLdapBindDN, service.PropLdapStartTLS, service.PropLdapSkipVerify}, ldapRebindMessage},
	{service.PropOidcClientSecret, []string{service.PropOidcIssuer, service.PropOidcClientID}, "OIDC Issuer 或 Client ID 已变更，请重新填写 Client Secret"},
}

// ldapRebindMessage 关闭 StartTLS 或改为跳过证书校验，同样可能把绑定密码明文或发往冒充的服务器
const ldapRebindMessage = "LDAP 地址、绑定 DN 或 TLS 设置已变更，请重新填写绑定密码"

// boolProperties 开关类配置：未设置与 false 等价
var boolProperties = map[string]bool{service.PropLdapStartTLS: true, service.PropLdapSkipVerify: true}

func sameTarget(k string, v interface{}, stored string) bool {
	s := fmt.Sprintf("%v", v)
	if boolProperties[k] {
		return (s == "true") == (stored == "true")
	}
	return s == storedValue(stored)
}

// licensedSwitches 需要专业版授权才能开启的开关及对应的授权功能（其他功能在各自文件的 init 里登记）
var licensedSwitches = map[string]string{service.PropOidcEnable: license.FeatureSSO}

// propertyChecks 保存前的组合校验（各功能在自己文件的 init 里登记）：item 是本次提交，current 是库里的值；
// 返回非空表示拒绝保存的原因
var propertyChecks []func(item map[string]interface{}, current map[string]string) string

// effectiveProperty 保存后的取值：本次提交了就用提交的值，否则用库里的值
func effectiveProperty(item map[string]interface{}, current map[string]string, k string) string {
	if v, ok := item[k]; ok {
		return fmt.Sprintf("%v", v)
	}
	return storedValue(current[k])
}

// readonlyProperties 由系统维护、不允许通过接口修改的配置项（version 用于判断是否需要数据库迁移）
var readonlyProperties = map[string]bool{"version": true, service.PropAdminRolesInited: true, strings.ToLower(proxySchemeMismatchKey): true}

// readonlyProperty MySQL 比较名称时不区分大小写、重音和末尾空格，换一种写法会写到同一行，所以这些写法都不接受
func readonlyProperty(name string) bool {
	return readonlyProperties[strings.ToLower(name)] || strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' })
}

// proxySchemeMismatchKey 不是配置项：读取设置时附带，表示管理员这次访问经过了未配置为可信的 HTTPS 反向代理（见 scheme.go）
const proxySchemeMismatchKey = "proxySchemeMismatch"

func (api PropertyApi) PropertyGetEndpoint(c echo.Context) error {
	properties := repository.PropertyRepository.FindAllMap(Ctx(c))
	result := make(map[string]interface{}, len(properties))
	for k, v := range properties {
		result[k] = v
	}
	for _, k := range secretProperties {
		if v := properties[k]; v != "" && v != "-" {
			result[k+"Set"] = true
		}
		result[k] = ""
	}
	result[proxySchemeMismatchKey] = ProxySchemeMismatch(c)
	return Success(c, result)
}

// secretKept 提交里没有新密钥、但库里已有旧密钥
func secretKept(item map[string]interface{}, current map[string]string, secret string) bool {
	if _, ok := item[secret]; ok {
		return false
	}
	p := current[secret]
	return p != "" && p != "-"
}

func (api PropertyApi) PropertyUpdateEndpoint(c echo.Context) error {
	var item map[string]interface{}
	if err := c.Bind(&item); err != nil {
		return err
	}
	for k := range item {
		if readonlyProperty(k) {
			delete(item, k)
		}
	}
	if v, ok := item[service.PropExternalURL]; ok {
		u, err := service.ParseExternalURL(fmt.Sprintf("%v", v))
		if err != nil {
			return Fail(c, -1, err.Error())
		}
		item[service.PropExternalURL] = u
	}
	current := repository.PropertyRepository.FindAllMap(Ctx(c))
	for _, k := range secretProperties {
		delete(item, k+"Set")
		if v, ok := item[k]; ok && fmt.Sprintf("%v", v) == "" {
			delete(item, k)
		}
	}
	for _, s := range secretTargets {
		if !secretKept(item, current, s.secret) {
			continue
		}
		for _, k := range s.targets {
			// 空值在库里存为 "-"
			if v, ok := item[k]; ok && !sameTarget(k, v, current[k]) {
				return Fail(c, -1, s.message)
			}
		}
	}
	// Webhook 地址换了而签名密钥留空时，旧密钥会发往新地址：必须重新填写（地址本身也按密钥保存，只能解密后比较）
	if v, ok := item[service.PropNotifyWebhookURL]; ok && secretKept(item, current, service.PropNotifyWebhookSecret) {
		if old, err := service.PropertyService.Secret(service.PropNotifyWebhookURL); err != nil || old != fmt.Sprintf("%v", v) {
			return Fail(c, -1, "Webhook 地址已变更，请重新填写签名密钥")
		}
	}
	// OIDC 等单点登录属于专业版功能：未授权时不能开启（关闭总是允许）
	for k, feature := range licensedSwitches {
		if v, ok := item[k]; ok && fmt.Sprintf("%v", v) == "true" && current[k] != "true" {
			if err := license.Require(feature); err != nil {
				return Fail(c, -1, err.Error())
			}
		}
	}

	for _, check := range propertyChecks {
		if msg := check(item, current); msg != "" {
			return Fail(c, -1, msg)
		}
	}

	if err := service.PropertyService.Update(item); err != nil {
		return err
	}
	return Success(c, nil)
}

// storedValue 库里的空值存为 "-"
func storedValue(v string) string {
	if v == "-" {
		return ""
	}
	return v
}

// 企业微信、钉钉、飞书的登录流程在企业版里，密钥的保护留在核心（见 service/sso_props.go）
func init() {
	// 平台密钥不回显；平台应用 ID 或接口地址变了时必须重新填写密钥
	secretProperties = append(secretProperties, service.CnSecretProperties()...)
	for secret, targets := range service.CnSecretTargets() {
		secretTargets = append(secretTargets, struct {
			secret  string
			targets []string
			message string
		}{secret, targets, "应用 ID 或接口地址已变更，请重新填写应用密钥"})
	}
	for _, k := range service.CnEnableProperties() {
		licensedSwitches[k] = license.FeatureSSO
	}
}
