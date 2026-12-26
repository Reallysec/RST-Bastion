// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package app

import (
	"net/http/httptest"
	"testing"
)

// 客户端 IP：未配置可信代理时一律取 TCP 对端；配置后只采信来自可信代理的 X-Forwarded-For，
// 并且从右往左跳过可信代理，客户端自己写进去的最左侧地址不被采信
func TestIPExtractorTrustsOnlyConfiguredProxies(t *testing.T) {
	ip := func(proxies []string, remote, xff string) string {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = remote
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		return newIPExtractor(proxies)(req)
	}
	if got := ip(nil, "203.0.113.5:4000", "1.2.3.4"); got != "203.0.113.5" {
		t.Fatalf("no proxies: %s", got)
	}
	// 私有网段默认也不信任
	if got := ip(nil, "10.1.2.3:4000", "1.2.3.4"); got != "10.1.2.3" {
		t.Fatalf("private peer without config: %s", got)
	}
	proxies := []string{"10.0.0.0/8", "bad-entry"}
	if got := ip(proxies, "203.0.113.5:4000", "1.2.3.4"); got != "203.0.113.5" {
		t.Fatalf("untrusted peer with XFF: %s", got)
	}
	if got := ip(proxies, "10.1.2.3:4000", "198.51.100.7"); got != "198.51.100.7" {
		t.Fatalf("trusted proxy: %s", got)
	}
	// 客户端伪造的地址在最左侧，代理追加的真实地址在右侧
	if got := ip(proxies, "10.1.2.3:4000", "1.2.3.4, 198.51.100.7"); got != "198.51.100.7" {
		t.Fatalf("spoofed leftmost XFF: %s", got)
	}
}
