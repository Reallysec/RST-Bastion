// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"testing"

	"next-terminal/server/common/guacamole"
	"next-terminal/server/global/gateway"
)

func TestApplyRDGateway(t *testing.T) {
	for _, c := range []struct{ gwUser, gwPass, domain, user, pass string }{
		{"", "", "", "asset", "asset-pass"},              // 网关没有账号：沿用资产账号
		{"gw", "gw-pass", "", "gw", "gw-pass"},           // 网关自己的账号
		{`CORP\gw`, "gw-pass", "CORP", "gw", "gw-pass"},  // 域账号拆开
		{"gw@corp.local", "p", "", "gw@corp.local", "p"}, // UPN 原样传递
		{"gw", "-", "", "gw", ""},                        // 没有填写密码时保存的是占位符，不能当作密码发出去
	} {
		cfg := guacamole.NewConfiguration()
		g := &gateway.Gateway{GatewayType: "rdp", IP: "10.0.0.1", Port: 443, Username: c.gwUser, Password: c.gwPass}
		if !g.IsRDGateway() {
			t.Fatal("rdp 类型应为 RD 网关")
		}
		applyRDGateway(cfg, g, "asset", "asset-pass")
		for k, want := range map[string]string{
			"gateway-hostname": "10.0.0.1", "gateway-port": "443",
			"gateway-domain": c.domain, "gateway-username": c.user, "gateway-password": c.pass,
		} {
			if got := cfg.GetParameter(k); got != want {
				t.Errorf("%q %s = %q，应为 %q", c.gwUser, k, got, want)
			}
		}
	}
	// 资产账号带域时同样拆开
	cfg := guacamole.NewConfiguration()
	applyRDGateway(cfg, &gateway.Gateway{IP: "h", Port: 1}, `D\u`, "p")
	if cfg.GetParameter("gateway-domain") != "D" || cfg.GetParameter("gateway-username") != "u" {
		t.Error("资产域账号没有拆开")
	}
	for _, typ := range []string{"", "ssh"} {
		if (&gateway.Gateway{GatewayType: typ}).IsRDGateway() {
			t.Errorf("%q 不是 RD 网关", typ)
		}
	}
}

func TestUnixText(t *testing.T) {
	for in, want := range map[string]string{"": "\n", "a": "a\n", "a\n": "a\n", "a\r\nb\r\n": "a\nb\n", "a\r\nb": "a\nb\n", "a\rb\n": "a\rb\n", "a\n\n": "a\n\n"} {
		if got := unixText(in); got != want {
			t.Errorf("%q → %q，应为 %q", in, got, want)
		}
	}
}
