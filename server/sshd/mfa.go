// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package sshd

import (
	"context"
	"errors"
	"io"
	"slices"

	"next-terminal/server/i18n"
	"next-terminal/server/model"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/gliderlabs/ssh"
	"github.com/manifoldco/promptui"
)

// mfaUI 内置 SSH 的多因素认证：身份验证器、RADIUS 动态口令、短信验证码（通行密钥只能在网页使用）。
// 失败计入与网页登录相同的失败次数（LoginGuard），每次连接最多尝试 5 次
func (gui Gui) mfaUI(sess ssh.Session, user model.User, remoteAddr string, username string) {
	fail := func(reason, msg string) {
		_ = service.UserService.SaveLoginLog(remoteAddr, "terminal", username, false, false, "", reason)
		_, _ = io.WriteString(sess, i18n.T(msg)+"\r\n")
	}
	methods := service.MfaService.TerminalMethods(&user)
	if len(methods) == 0 {
		switch {
		case service.IdpManaged(&user):
			// 单点登录账号在网页上由身份提供方认证，无法在本地登记验证方式
			fail("尚未设置多因素认证", "管理员要求多因素认证，单点登录账号不能使用内置 SSH，请通过网页访问。")
		case service.WebauthnService.Count(user.ID) == 0:
			fail("尚未设置多因素认证", "管理员要求开启多因素认证，请先登录网页完成设置。")
		default:
			fail("内置 SSH 不支持通行密钥", "该账号只能使用通行密钥验证，请通过网页登录。")
		}
		return
	}
	labels := map[string]string{service.MfaTOTP: i18n.T("身份验证器"), service.MfaRadius: i18n.T("RADIUS 动态口令"), service.MfaSMS: i18n.T("短信验证码")}
	method := methods[0]
	if len(methods) > 1 {
		items := make([]string, len(methods))
		for i, m := range methods {
			items[i] = labels[m]
		}
		sel := promptui.Select{Label: i18n.T("请选择验证方式"), Items: items, Stdin: sess, Stdout: sess}
		i, _, err := sel.Run()
		if err != nil {
			return
		}
		method = methods[i]
	}
	if method == service.MfaSMS {
		phone, err := service.MfaService.TerminalSendSms(context.TODO(), &user, remoteAddr)
		if err != nil {
			_, _ = io.WriteString(sess, i18n.Msg(err.Error())+"\r\n")
			return
		}
		_, _ = io.WriteString(sess, i18n.Tf("验证码已发送至 %s", phone)+"\r\n")
	}
	label := map[string]string{service.MfaTOTP: "请输入双因素认证授权码", service.MfaRadius: "请输入动态口令", service.MfaSMS: "请输入短信验证码"}[method]
	prompt := promptui.Prompt{
		Label: i18n.T(label),
		Validate: func(s string) error {
			if s == "" {
				return errors.New(i18n.T("请输入验证码"))
			}
			return nil
		},
		Mask:   '*',
		Stdin:  sess,
		Stdout: sess,
	}
	for i := 0; i < 5; i++ {
		code, err := prompt.Run()
		if err != nil {
			return
		}
		// 失败计数（LoginGuard）在 TerminalVerify 里统一处理
		err = service.MfaService.TerminalVerify(context.TODO(), &user, service.MfaProof{Method: method, Code: code}, remoteAddr)
		if errors.Is(err, service.ErrMfaLocked) {
			_, _ = io.WriteString(sess, i18n.T("登录失败次数过多，请等待5分钟后再试")+"\r\n")
			return
		}
		if err == nil {
			// 全部认证因素通过后才进入登录审批（审批人不需要处理会因验证码错误而失败的登录）
			ok, note := loginReview(sess, user, remoteAddr)
			if !ok {
				return
			}
			_ = service.UserService.SaveLoginLog(remoteAddr, "terminal", username, true, false, utils.UUID(), note)
			gui.MainUI(sess, user)
			return
		}
		fail("多因素认证失败："+err.Error(), "您输入的双因素认证授权码不匹配")
		if errors.Is(err, service.ErrMfaTooMany) || slices.Contains([]error{service.ErrMfaMethod}, err) {
			return
		}
	}
}
