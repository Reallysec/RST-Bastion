// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package security

import "testing"

func TestAllowedFirstMatchByPriority(t *testing.T) {
	m := NewManager()
	m.Add(&Security{ID: "a", Rule: RuleReject, IP: "10.0.0.0/8", Priority: 10})
	m.Add(&Security{ID: "b", Rule: RuleAllow, IP: "10.1.1.1, 192.168.1.1-192.168.1.9", Priority: 1})

	cases := map[string]bool{
		"10.1.1.1":        true,  // 高优先级 allow 先命中
		"10.2.2.2":        false, // 只命中 reject
		"192.168.1.5":     true,  // 范围
		"192.168.1.10":    true,  // 未命中任何规则
		"::ffff:10.2.2.2": false,
		"not-an-ip":       false,
	}
	for ip, want := range cases {
		if got := m.Allowed(ip); got != want {
			t.Errorf("Allowed(%q) = %v, want %v", ip, got, want)
		}
	}
}

func TestAllowedIPv6(t *testing.T) {
	m := NewManager()
	m.Add(&Security{ID: "a", Rule: RuleReject, IP: "fd00::/8", Priority: 1})
	if m.Allowed("fd00::1") {
		t.Fatal("fd00::1 should be rejected")
	}
	if !m.Allowed("2001:db8::1") {
		t.Fatal("2001:db8::1 should be allowed")
	}
}
