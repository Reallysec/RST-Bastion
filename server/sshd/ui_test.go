// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package sshd

import (
	"testing"

	"next-terminal/server/api"

	gossh "golang.org/x/crypto/ssh"
)

func TestShellEnd(t *testing.T) {
	online, gone := make(chan struct{}), make(chan struct{})
	close(gone)
	for name, c := range map[string]struct {
		err  error
		gone chan struct{}
		want int
	}{
		"退出码为 0":     {nil, online, api.Normal},
		"最后一条命令返回非零": {&gossh.ExitError{}, online, api.Normal},
		"到资产的连接断开":   {&gossh.ExitMissingError{}, online, api.TunnelClosed},
		"用户关闭窗口":     {&gossh.ExitMissingError{}, gone, api.Normal},
	} {
		if code, _ := shellEnd(c.err, c.gone); code != c.want {
			t.Errorf("%s: code = %d, want %d", name, code, c.want)
		}
	}
}
