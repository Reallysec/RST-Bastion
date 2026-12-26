// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import "testing"

func TestPolicyMatchesIP(t *testing.T) {
	cases := []struct {
		group, ip string
		want      bool
	}{
		{"192.168.1.0/24, 10.0.0.1", "10.0.0.1", true}, // 逗号后带空格
		{"192.168.1.10-192.168.1.20", "192.168.1.15", true},
		{"192.168.1.10-192.168.1.20", "192.168.1.21", false},
		{"0.0.0.0", "203.0.113.9", true},
		{"fd00::/8", "fd00::1", true},
		{"10.0.0.0/8", "not-an-ip", false},
	}
	for _, c := range cases {
		if got := policyMatchesIP(c.group, c.ip); got != c.want {
			t.Errorf("policyMatchesIP(%q, %q) = %v, want %v", c.group, c.ip, got, c.want)
		}
	}
}

func TestInTimeRange(t *testing.T) {
	cases := []struct {
		r, now string
		want   bool
	}{
		{"08:00~12:00", "08:00", true},
		{"08:00~12:00", "12:00", false}, // 半开区间
		{"23:30~00:00", "23:45", true},  // 结束于午夜
		{"00:00~00:00", "13:00", true},  // 全天
		{"bad", "10:00", false},
	}
	for _, c := range cases {
		if got := inTimeRange(c.r, c.now); got != c.want {
			t.Errorf("inTimeRange(%q, %q) = %v, want %v", c.r, c.now, got, c.want)
		}
	}
}
