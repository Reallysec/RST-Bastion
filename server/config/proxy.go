// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package config

import (
	"net"
	"strings"
)

// ParseTrustedProxies 解析 server.trusted-proxies：CIDR 或单个 IP（按 /32、/128 处理），无效的条目跳过并返回。
// 客户端 IP（X-Forwarded-For）与访问协议（X-Forwarded-Proto）都只信任来自这些地址的请求头
func ParseTrustedProxies(list []string) (nets []*net.IPNet, invalid []string) {
	for _, p := range list {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.Contains(p, "/") {
			if strings.Contains(p, ":") {
				p += "/128"
			} else {
				p += "/32"
			}
		}
		_, n, err := net.ParseCIDR(p)
		if err != nil {
			invalid = append(invalid, p)
			continue
		}
		nets = append(nets, n)
	}
	return nets, invalid
}
