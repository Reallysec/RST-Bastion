// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package sshd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"

	"next-terminal/server/branding"
	"next-terminal/server/common/nt"
	"next-terminal/server/config"
	"next-terminal/server/global/security"
	"next-terminal/server/i18n"
	"next-terminal/server/log"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/gliderlabs/ssh"
	"gorm.io/gorm"
)

var Sshd *sshd

type sshd struct {
	gui *Gui
}

func init() {
	gui := &Gui{}
	Sshd = &sshd{
		gui: gui,
	}
}

func remoteHost(addr net.Addr) string {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func (sshd sshd) passwordAuth(ctx ssh.Context, pass string) bool {
	// 原生客户端连接令牌（见 native.go）
	if ok, handled := sshd.nativePasswordAuth(ctx, pass); handled {
		return ok
	}
	username := loginUsername(ctx.User())
	remoteAddr := remoteHost(ctx.RemoteAddr())
	// 检查锁定并预先计入一次失败（并发连接不能同时通过检查），校验通过后撤销
	if !service.LoginGuard.Begin(remoteAddr, username) {
		return false
	}
	user, err := repository.UserRepository.FindByUsername(context.TODO(), username)
	if err == nil {
		// 本地账号比对本地密码，LDAP 账号向目录验证，单点登录账号不能用密码登录
		err = service.VerifyPassword(&user, pass)
	}
	if err != nil {
		// 保存登录日志
		_ = service.UserService.SaveLoginLog(remoteAddr, "terminal", username, false, false, "", "账号或密码不正确")
		return false
	}
	if user.Status == nt.StatusDisabled {
		service.LoginGuard.Release(remoteAddr, username)
		return false
	}
	service.LoginGuard.Reset(remoteAddr, username)
	return true
}

func (sshd sshd) connCallback(ctx ssh.Context, conn net.Conn) net.Conn {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		host = conn.RemoteAddr().String()
	}
	if !security.GlobalSecurityManager.Allowed(host) {
		_, _ = conn.Write([]byte("your access request was denied :(\n"))
		_ = conn.Close()
		return nil
	}
	// 包装连接：经令牌认证后启用空闲超时与最长时长（见 native.go）
	return nativeWrapConn(ctx, conn)
}

func (sshd sshd) sessionHandler(sess ssh.Session) {
	defer func() {
		_ = sess.Close()
	}()

	// 原生客户端连接令牌：跳过菜单，直接接入令牌限定的资产与账号（见 native.go）
	if tok, ok := nativeTokenOf(sess.Context()); ok {
		sshd.nativeSession(sess, tok)
		return
	}

	// 客户端可以在认证期间换用户名重试：认证回调核对的是 Context().User()（第一次尝试的用户名），
	// sess.User() 是最后一次请求的用户名。两者不同时拒绝，否则能用自己的密码以他人身份登录
	if sess.User() != sess.Context().User() {
		_ = service.UserService.SaveLoginLog(remoteHost(sess.RemoteAddr()), "terminal", loginUsername(sess.User()), false, false, "", "认证期间更换了用户名")
		_, _ = io.WriteString(sess, i18n.T("您输入的账户或密码不正确.")+"\n")
		return
	}

	username, assetName := splitDirectLogin(sess.User())
	if assetName != "" {
		sess.Context().SetValue(ctxDirectAsset, assetName)
	}
	remoteAddr := remoteHost(sess.RemoteAddr())

	user, err := repository.UserRepository.FindByUsername(context.TODO(), username)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			_, _ = io.WriteString(sess, i18n.T("您输入的账户或密码不正确.")+"\n")
		} else {
			_, _ = io.WriteString(sess, err.Error())
		}
		return
	}
	if user.Status == nt.StatusDisabled {
		_, _ = io.WriteString(sess, i18n.T("该账户已停用.")+"\n")
		return
	}
	// 登录策略（IP、时间段）对内置 SSH 同样生效；原实现只在网页登录时检查
	if err := service.LoginPolicyService.Check(user.ID, remoteAddr); err != nil {
		_ = service.UserService.SaveLoginLog(remoteAddr, "terminal", username, false, false, "", err.Error())
		_, _ = io.WriteString(sess, i18n.Msg(err.Error())+"\n")
		return
	}

	// 需要先修改密码（被要求改密或已过期）时不能经内置 SSH 登录，必须先到网页修改
	if service.PasswordPolicyService.MustChange(&user) {
		_ = service.UserService.SaveLoginLog(remoteAddr, "terminal", username, false, false, "", "密码已过期或需要修改")
		_, _ = io.WriteString(sess, i18n.T("密码已过期或需要修改，请先登录网页修改密码。")+"\n")
		return
	}

	if sess.PublicKey() != nil {
		// 以实际完成认证的公钥重新查找归属，不信任认证阶段写入上下文的值
		if !keyBelongsTo(sess.PublicKey(), user.ID, user.Username, true) {
			_, _ = io.WriteString(sess, i18n.T("您输入的账户或密码不正确.")+"\n")
			return
		}
	}

	// 判断是否需要进行多因素认证（策略见 service/mfa.go），公钥登录同样需要；
	// 单点登录账号用公钥登录时不经过身份提供方，不享受网页登录的豁免
	if service.MfaService.TerminalRequired(&user) {
		sshd.gui.mfaUI(sess, user, remoteAddr, username)
	} else {
		ok, note := loginReview(sess, user, remoteAddr)
		if !ok {
			return
		}
		// 保存登录日志
		_ = service.UserService.SaveLoginLog(remoteAddr, "terminal", username, true, false, utils.LongUUID(), note)
		if sess.PublicKey() != nil {
			_, _ = io.WriteString(sess, "\n"+i18n.T("公钥认证成功")+"\n")
		}
		sshd.gui.MainUI(sess, user)
	}
}

func (sshd sshd) publicKeyAuth(ctx ssh.Context, key ssh.PublicKey) bool {
	// 令牌格式的用户名只能用令牌口令登录（见 native.go）
	if nativePublicKeyDenied(ctx) {
		return false
	}
	user, err := repository.UserRepository.FindByUsername(context.TODO(), loginUsername(ctx.User()))
	if err != nil {
		return false
	}
	return keyBelongsTo(key, user.ID, user.Username, false)
}

// keyBelongsTo 公钥是否属于该用户：优先用该用户在个人中心登记的公钥（按用户 + 指纹查找）；
// touch 为 true 时（登录成功后）记下最近使用时间。
// 兼容旧配置：sshd.authorized-keys 文件中注释等于用户名的公钥（已弃用，建议改为在个人中心登记）。
func keyBelongsTo(key ssh.PublicKey, userId, username string, touch bool) bool {
	if keyId, found := service.UserPublicKeyService.Match(userId, key); found {
		if touch {
			_ = repository.UserPublicKeyRepository.TouchLastUsed(context.TODO(), keyId)
		}
		return true
	}
	comment, ok := findAuthorizedKeyComment(key)
	return ok && comment != "" && comment == username
}

func (sshd sshd) Serve() {
	ssh.Handle(func(s ssh.Session) {
		_, _ = io.WriteString(s, branding.Hi)
		sshd.sessionHandler(s)
	})

	fmt.Printf("⇨ sshd server started on %v\n", config.GlobalCfg.Sshd.Addr)
	err := ssh.ListenAndServe(
		config.GlobalCfg.Sshd.Addr,
		nil,
		ssh.PublicKeyAuth(sshd.publicKeyAuth),
		ssh.PasswordAuth(sshd.passwordAuth),
		ssh.HostKeyFile(config.GlobalCfg.Sshd.Key),
		ssh.WrapConn(sshd.connCallback),
		sshd.nativeSubsystems(),
	)
	log.Fatal(fmt.Sprintf("启动sshd服务失败: %v", err.Error()))
}
