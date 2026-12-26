// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"errors"
	"net"
	"testing"

	"github.com/jordan-wright/email"
)

// 只检查地址能否解析，不要求本机能连接 ::1
func TestDeliverMailAcceptsBracketedIPv6(t *testing.T) {
	for _, host := range []string{"[::1]", "::1"} {
		e := email.NewEmail()
		e.From, e.To, e.Text = "a@example.com", []string{"b@example.com"}, []byte("x")
		err := deliverMail(e, host, "1", "a@example.com", "")
		var addrErr *net.AddrError
		if err == nil || errors.As(err, &addrErr) {
			t.Errorf("%s：期望连接失败而不是地址错误，得到 %v", host, err)
		}
	}
}
