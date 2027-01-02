// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"strconv"
	"strings"

	"next-terminal/server/common/guacamole"
	"next-terminal/server/global/gateway"
)

// applyRDGateway 微软远程桌面网关由 guacd 直接连接，这里只下发参数，不建立隧道
func applyRDGateway(cfg *guacamole.Configuration, g *gateway.Gateway, assetUser, assetPass string) {
	account, password := assetUser, assetPass
	// "-" 是表示未填写的占位符
	if g.Username != "" && g.Username != "-" {
		account, password = g.Username, g.Password
		if password == "-" {
			password = ""
		}
	}
	cfg.SetParameter("gateway-hostname", g.IP)
	cfg.SetParameter("gateway-port", strconv.Itoa(g.Port))
	if domain, name, ok := strings.Cut(account, `\`); ok {
		account = name
		if domain != "" {
			cfg.SetParameter("gateway-domain", domain)
		}
	}
	cfg.SetParameter("gateway-username", account)
	cfg.SetParameter("gateway-password", password)
}
