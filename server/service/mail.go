// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"fmt"
	"next-terminal/server/common/nt"

	"next-terminal/server/branding"
	"next-terminal/server/log"
	"next-terminal/server/repository"

	"github.com/jordan-wright/email"
)

var MailService = new(mailService)

type mailService struct {
}

func (r mailService) SendMail(to, subject, text string) {
	if err := r.Send(to, subject, text); err != nil {
		log.Error("邮件发送失败", log.String("err", err.Error()))
	}
}

// Send 发送邮件并返回错误。账号同时作为发件人；未填写密码时不做 SMTP 认证（内网免认证的中继）
func (r mailService) Send(to, subject, text string) error {
	propertiesMap := repository.PropertyRepository.FindAllMap(context.TODO())
	host := propertiesMap[nt.MailHost]
	port := propertiesMap[nt.MailPort]
	username := propertiesMap[nt.MailUsername]
	password := propertiesMap[nt.MailPassword]
	if password == "-" {
		password = ""
	}

	if host == "" || host == "-" || port == "" || port == "-" || username == "" || username == "-" {
		log.Warn("邮箱信息不完整，跳过发送邮件。")
		return errors.New("邮件服务器未配置")
	}

	e := email.NewEmail()
	e.From = fmt.Sprintf("%s <%s>", branding.Name, username)
	e.To = []string{to}
	e.Subject = subject
	e.Text = []byte(text)
	return deliverMail(e, host, port, username, password)
}
