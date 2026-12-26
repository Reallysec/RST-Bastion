// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"encoding/json"
	"net/http"
	"next-terminal/server/service"
	"strings"
	"testing"
)

func TestPropertySecretsNeverReturned(t *testing.T) {
	setTestProps(t, map[string]interface{}{
		service.PropLdapURL: "ldap://ldap.example.org", service.PropLdapBindDN: "cn=svc",
		service.PropLdapBindPassword: "svc-pass", service.PropOidcClientSecret: "client-secret",
	})
	_, env := call(t, PropertyApi{}.PropertyGetEndpoint, http.MethodGet, "/properties", "")
	var props map[string]interface{}
	if err := json.Unmarshal(env.Data, &props); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{service.PropLdapBindPassword, service.PropOidcClientSecret} {
		if props[k] != "" || props[k+"Set"] != true {
			t.Errorf("%s = %v, set = %v", k, props[k], props[k+"Set"])
		}
	}
	if strings.Contains(string(env.Data), "svc-pass") || strings.Contains(string(env.Data), "v2:") {
		t.Fatal("secret or its ciphertext returned to the browser")
	}

	// 地址变了而密码留空：拒绝，避免已保存的密码发往新地址
	_, env = call(t, PropertyApi{}.PropertyUpdateEndpoint, http.MethodPut, "/properties",
		`{"ldap-url":"ldap://attacker.example.org","ldap-bind-password":""}`)
	if env.Code == 1 || !strings.Contains(env.Message, "绑定密码") {
		t.Fatalf("kept secret sent to a new address: %+v", env)
	}
	// 地址不变、密码留空：保持原密码
	_, env = call(t, PropertyApi{}.PropertyUpdateEndpoint, http.MethodPut, "/properties",
		`{"ldap-url":"ldap://ldap.example.org","ldap-bind-dn":"cn=svc","ldap-bind-password":""}`)
	if env.Code != 1 {
		t.Fatalf("save without password: %+v", env)
	}
	if v, err := service.PropertyService.Secret(service.PropLdapBindPassword); err != nil || v != "svc-pass" {
		t.Fatalf("secret after save %q %v", v, err)
	}
}

// 测试环境没有授权：不能开启 LDAP / OIDC 登录，关闭总是允许
func TestEnableSSORequiresLicense(t *testing.T) {
	setTestProps(t, map[string]interface{}{service.PropLdapEnable: "false", service.PropMfaSmsEnable: "false", service.PropOidcEnable: "false", service.PropWecomEnable: "false"})
	// LDAP 与多因素认证不需要授权
	for _, k := range []string{service.PropLdapEnable, service.PropMfaSmsEnable} {
		if _, env := call(t, PropertyApi{}.PropertyUpdateEndpoint, http.MethodPut, "/properties", `{"`+k+`":"true"}`); env.Code != 1 {
			t.Fatalf("enable %s: %+v", k, env)
		}
	}
	for _, k := range []string{service.PropOidcEnable, service.PropWecomEnable} {
		_, env := call(t, PropertyApi{}.PropertyUpdateEndpoint, http.MethodPut, "/properties", `{"`+k+`":"true"}`)
		if env.Code == 1 || !strings.Contains(env.Message, "专业版") {
			t.Fatalf("%s enabled without license: %+v", k, env)
		}
		_, env = call(t, PropertyApi{}.PropertyUpdateEndpoint, http.MethodPut, "/properties", `{"`+k+`":"false"}`)
		if env.Code != 1 {
			t.Fatalf("%s disable: %+v", k, env)
		}
	}
}

// L3：改了 StartTLS 或证书校验而绑定密码留空：保存和测试连接都要求重新填写
func TestLdapTLSChangeRequiresBindPassword(t *testing.T) {
	setTestProps(t, map[string]interface{}{
		service.PropLdapURL: "ldap://ldap.example.org", service.PropLdapBindDN: "cn=svc",
		service.PropLdapBindPassword: "svc-pass", service.PropLdapStartTLS: "true", service.PropLdapSkipVerify: "false",
	})
	for _, body := range []string{
		`{"ldap-url":"ldap://ldap.example.org","ldap-bind-dn":"cn=svc","ldap-start-tls":false,"ldap-bind-password":""}`,
		`{"ldap-url":"ldap://ldap.example.org","ldap-bind-dn":"cn=svc","ldap-skip-verify":true,"ldap-bind-password":""}`,
	} {
		_, env := call(t, PropertyApi{}.PropertyUpdateEndpoint, http.MethodPut, "/properties", body)
		if env.Code == 1 || !strings.Contains(env.Message, "绑定密码") {
			t.Fatalf("TLS change kept the secret: %s %+v", body, env)
		}
	}
	// 开关未变（布尔与字符串都可以）：允许
	_, env := call(t, PropertyApi{}.PropertyUpdateEndpoint, http.MethodPut, "/properties",
		`{"ldap-url":"ldap://ldap.example.org","ldap-bind-dn":"cn=svc","ldap-start-tls":true,"ldap-skip-verify":false,"ldap-bind-password":""}`)
	if env.Code != 1 {
		t.Fatalf("unchanged save: %+v", env)
	}

	for _, body := range []string{
		`{"url":"ldap://ldap.example.org","bindDn":"cn=svc","startTls":false,"skipVerify":false,"baseDn":"dc=x","userFilter":"(uid={username})"}`,
		`{"url":"ldap://ldap.example.org","bindDn":"cn=svc","startTls":true,"skipVerify":true,"baseDn":"dc=x","userFilter":"(uid={username})"}`,
	} {
		_, env := call(t, LdapApi{}.LdapTestEndpoint, http.MethodPost, "/ldap-test", body)
		if env.Code == 1 || !strings.Contains(env.Message, "绑定密码") {
			t.Fatalf("test endpoint used the saved secret after TLS change: %s %+v", body, env)
		}
	}
}
