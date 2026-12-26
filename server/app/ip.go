// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package app

import (
	"next-terminal/server/config"
	"next-terminal/server/log"

	"github.com/labstack/echo/v4"
)

// newIPExtractor 未配置可信代理时直接使用 TCP 对端地址，防止伪造 X-Forwarded-For
// 绕过 IP 访问控制、登录策略与登录失败锁定。可信代理的解析与 api.RequestScheme 共用 config.ParseTrustedProxies
func newIPExtractor(trustedProxies []string) echo.IPExtractor {
	nets, invalid := config.ParseTrustedProxies(trustedProxies)
	for _, p := range invalid {
		log.Warn("忽略无效的可信代理地址", log.String("value", p))
	}
	if len(nets) == 0 {
		return echo.ExtractIPDirect()
	}
	options := make([]echo.TrustOption, 0, len(nets)+3)
	for _, n := range nets {
		options = append(options, echo.TrustIPRange(n))
	}
	options = append(options, echo.TrustLoopback(false), echo.TrustLinkLocal(false), echo.TrustPrivateNet(false))
	return echo.ExtractIPFromXFFHeader(options...)
}
