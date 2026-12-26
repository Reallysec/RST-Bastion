// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package gateway

import "net"

// permitted 该连接的来源是否允许使用本隧道：本机与 allowed 中的地址；allowed 为空表示不限制
func (r *Tunnel) permitted(conn net.Conn) bool {
	if len(r.allowed) == 0 {
		return true
	}
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	_, ok := r.allowed[ip.String()]
	return ok
}
