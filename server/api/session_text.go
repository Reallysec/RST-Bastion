// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import "strings"

// unixText 浏览器编辑框可能提交 CRLF，写进 Linux 脚本和配置文件会出错；单独的 CR 可能是文件原有内容，不改动
func unixText(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	if !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	return s
}
