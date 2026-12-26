// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"encoding/csv"
	"strings"
)

// writeCSVRow 写一行导出数据。以 = + - @ 制表符、回车开头的单元格前面加单引号，
// 防止用户名、失败原因等用户可控的内容在 Excel/WPS 中被当作公式执行（CSV 注入）。所有 CSV 导出都经过这里
func writeCSVRow(w *csv.Writer, row []string) {
	safe := make([]string, len(row))
	for i, v := range row {
		if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
			v = "'" + v
		}
		safe[i] = v
	}
	_ = w.Write(safe)
}
