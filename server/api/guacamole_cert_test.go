// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"testing"

	"next-terminal/server/common/guacamole"
)

func TestApplyRdpCertPolicy(t *testing.T) {
	run := func(attrs map[string]string) map[string]string {
		c := guacamole.NewConfiguration()
		c.SetParameter(guacamole.IgnoreCert, "true")
		for k, v := range attrs {
			c.SetParameter(k, v)
		}
		applyRdpCertPolicy(attrs, "", c)
		return c.Parameters
	}
	// 默认：与历史行为一致，不校验
	if p := run(map[string]string{guacamole.CertFingerprints: "sha256:aa"}); p[guacamole.IgnoreCert] != "true" || p[guacamole.CertFingerprints] != "" {
		t.Fatalf("default: %v", p)
	}
	// 打开校验、未填指纹：按 CA 校验
	if p := run(map[string]string{guacamole.VerifyCert: "true"}); p[guacamole.IgnoreCert] != "false" || p[guacamole.VerifyCert] != "" {
		t.Fatalf("verify: %v", p)
	}
	// 打开校验并固定指纹
	if p := run(map[string]string{guacamole.VerifyCert: "true", guacamole.CertFingerprints: " sha256:aa,sha256:bb "}); p[guacamole.IgnoreCert] != "false" || p[guacamole.CertFingerprints] != "sha256:aa,sha256:bb" {
		t.Fatalf("pinned: %v", p)
	}
	// 常见写法统一为 guacd 的格式
	for in, want := range map[string]string{
		"sha256 Fingerprint=C1:63:CF": "sha256:c1:63:cf",
		"C1:63:CF":                    "sha256:c1:63:cf",
		"SHA256:C163CF":               "sha256:c1:63:cf",
		"0102030405060708090a0b0c0d0e0f1011121314": "sha1:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14",
		"sha256:aa, AA:BB":                         "sha256:aa,sha256:aa:bb",
	} {
		if got := normalizeCertFingerprints(in); got != want {
			t.Errorf("normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

// 校验证书时绝不下发 any 或 rdp（旧的 RDP 安全层不执行证书校验，可被中间人降级）
func TestRdpVerifyNeverAllowsLegacySecurity(t *testing.T) {
	run := func(attrs map[string]string, security string) map[string]string {
		c := guacamole.NewConfiguration()
		c.SetParameter(guacamole.Security, "any")
		for k, v := range attrs {
			c.SetParameter(k, v)
		}
		applyRdpCertPolicy(attrs, security, c)
		return c.Parameters
	}
	verify := map[string]string{guacamole.VerifyCert: "true", guacamole.Security: "rdp"}
	for _, sec := range []string{"", "any", "rdp", "vmconnect"} {
		if p := run(verify, sec); p[guacamole.Security] != "nla" {
			t.Errorf("verify with %q: security = %q", sec, p[guacamole.Security])
		}
	}
	for _, sec := range []string{"nla", "tls", "nla-ext"} {
		if p := run(verify, sec); p[guacamole.Security] != sec {
			t.Errorf("verify with %q: security = %q", sec, p[guacamole.Security])
		}
	}
	// 不校验：与历史行为一致，资产属性里的 security 不生效
	if p := run(map[string]string{guacamole.Security: "tls"}, ""); p[guacamole.Security] != "any" || p[guacamole.IgnoreCert] != "true" {
		t.Fatalf("no verify: %v", p)
	}
}
