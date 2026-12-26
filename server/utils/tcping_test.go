// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package utils_test

import (
	"net"
	"testing"

	"next-terminal/server/utils"
)

func TestTcping(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
		if err != nil {
			t.Logf("本机不支持 %s，跳过：%v", host, err)
			continue
		}
		port := l.Addr().(*net.TCPAddr).Port
		// 有的 Windows 能监听 ::1 却禁止连接它：先直接连一次，连不上说明是环境限制
		if c, err := net.Dial("tcp", l.Addr().String()); err != nil {
			t.Logf("本机不能连接 %s，跳过：%v", host, err)
			_ = l.Close()
			continue
		} else {
			_ = c.Close()
		}
		for _, h := range []string{host, "[" + host + "]"} {
			if ok, err := utils.Tcping(h, port); !ok || err != nil {
				t.Errorf("%s 应可达：%v", h, err)
			}
		}
		_ = l.Close()
		if ok, err := utils.Tcping(host, port); ok || err == nil {
			t.Errorf("%s 端口已关闭，应不可达", host)
		}
	}
}
