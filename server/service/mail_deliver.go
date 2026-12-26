// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"crypto/tls"
	"net"
	"net/smtp"
	"strings"

	"github.com/jordan-wright/email"
)

// smtpImplicitTLS 465 端口在连接一开始就是 TLS，用普通方式发送会一直等不到服务器问候
func smtpImplicitTLS(port string) bool {
	return strings.TrimSpace(port) == "465"
}

func deliverMail(e *email.Email, host, port, username, password string) error {
	// IPv6 地址可能带方括号保存，JoinHostPort 会再加一层
	host = strings.Trim(host, "[]")
	addr := net.JoinHostPort(host, strings.TrimSpace(port))
	var auth smtp.Auth
	if password != "" {
		auth = smtp.PlainAuth("", username, password, host)
	}
	if smtpImplicitTLS(port) {
		return e.SendWithTLS(addr, auth, &tls.Config{ServerName: host})
	}
	return e.Send(addr, auth)
}
