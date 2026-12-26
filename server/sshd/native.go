// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package sshd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/i18n"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/gliderlabs/ssh"
)

// 原生客户端连接令牌（见 service/native_token.go）：用户名为 rst_xxx 的连接用令牌口令认证，
// 认证后跳过菜单直接接入令牌限定的资产与账号。终端走与菜单接入相同的 handleAccessAsset（录像、命令过滤、会话记录），
// 文件传输走 SFTP 子系统代理（按授权策略的上传、下载、删除、重命名、建目录权限执行，并写文件日志）。
//
// 一条令牌连接只能打开一个会话通道，会话结束即关闭连接（ControlMaster 等复用连接不能在令牌过期、作废后继续开新会话）；
// 打开会话时计一次令牌使用并登记连接，作废令牌或用户凭证失效时关闭。令牌连接另有空闲超时与最长时长。

const (
	ctxNativeToken = "nativeToken"
	ctxNativeConn  = "nativeTimeoutConn"
)

// ModeSftp 原生 SFTP 客户端的会话模式（没有录像，文件操作记入文件日志）
const ModeSftp = "sftp"

// nativeLoginAgent 登录日志里的客户端标识
const nativeLoginAgent = "terminal/native"

// 令牌连接的空闲超时与最长时长（会话本身另受系统设置里的会话空闲超时、最长时长约束）
var (
	nativeIdleTimeout = 30 * time.Minute
	nativeMaxLifetime = 12 * time.Hour
)

// nativeConn 经令牌认证的连接
type nativeConn struct {
	tok    service.NativeToken
	opened atomic.Bool
}

// nativeTimeoutConn 包装每条入站连接；经令牌认证后启用空闲超时与最长时长，其他连接行为不变
type nativeTimeoutConn struct {
	net.Conn
	active atomic.Bool
	mu     sync.Mutex
	idle   time.Duration
	limit  time.Time
}

func (c *nativeTimeoutConn) refresh() {
	if !c.active.Load() {
		return
	}
	c.mu.Lock()
	d := time.Now().Add(c.idle)
	if d.After(c.limit) {
		d = c.limit
	}
	c.mu.Unlock()
	_ = c.Conn.SetDeadline(d)
}

func (c *nativeTimeoutConn) activate(idle, max time.Duration) {
	c.mu.Lock()
	c.idle, c.limit = idle, time.Now().Add(max)
	c.mu.Unlock()
	c.active.Store(true)
	c.refresh()
}

func (c *nativeTimeoutConn) Read(b []byte) (int, error) {
	c.refresh()
	return c.Conn.Read(b)
}

func (c *nativeTimeoutConn) Write(b []byte) (int, error) {
	c.refresh()
	return c.Conn.Write(b)
}

// nativeWrapConn 在 WrapConn 回调里包装连接，令牌认证通过后启用超时
func nativeWrapConn(ctx ssh.Context, conn net.Conn) net.Conn {
	if conn == nil {
		return nil
	}
	tc := &nativeTimeoutConn{Conn: conn}
	ctx.SetValue(ctxNativeConn, tc)
	return tc
}

// nativePasswordAuth 用户名是令牌格式（rst_ + 16 位十六进制）时只按令牌认证，不再尝试同名的平台用户。
// handled 为 false 表示不是令牌格式，按普通用户认证。
func (sshd sshd) nativePasswordAuth(ctx ssh.Context, pass string) (ok, handled bool) {
	name := ctx.User()
	base := loginUsername(name)
	if !service.IsNativeTokenName(base) {
		return false, false
	}
	remote := remoteHost(ctx.RemoteAddr())
	if base != name {
		// rst_xxx@资产名：令牌已限定资产，不支持这种写法
		_ = service.UserService.SaveLoginLog(remote, nativeLoginAgent, base, false, false, "", "连接令牌无效或已过期")
		return false, true
	}
	tok, _, valid := service.NativeTokenService.Authenticate(name, pass)
	if !valid {
		_ = service.UserService.SaveLoginLog(remote, nativeLoginAgent, name, false, false, "", "连接令牌无效或已过期")
		return false, true
	}
	ctx.SetValue(ctxNativeToken, &nativeConn{tok: tok})
	if tc, ok := ctx.Value(ctxNativeConn).(*nativeTimeoutConn); ok {
		tc.activate(nativeIdleTimeout, nativeMaxLifetime)
	}
	return true, true
}

// nativePublicKeyDenied 令牌格式的用户名不能用公钥登录（只能用令牌口令）
func nativePublicKeyDenied(ctx ssh.Context) bool {
	return service.IsNativeTokenName(loginUsername(ctx.User()))
}

// nativeTokenOf 本连接是否经令牌认证
func nativeTokenOf(ctx ssh.Context) (*service.NativeToken, bool) {
	nc, ok := ctx.Value(ctxNativeToken).(*nativeConn)
	if !ok || nc == nil {
		return nil, false
	}
	return &nc.tok, true
}

type closerFunc func()

func (f closerFunc) Close() error { f(); return nil }

// nativeBegin 打开会话：每条令牌连接只允许一个会话通道；计一次令牌使用（过期、作废、用完的令牌拒绝）并登记连接。
// 返回的 done 在会话结束时调用：注销并关闭整条连接。
func nativeBegin(ctx ssh.Context) (tok *service.NativeToken, done func(), err error) {
	nc, ok := ctx.Value(ctxNativeToken).(*nativeConn)
	if !ok || nc == nil {
		return nil, func() {}, errors.New("连接令牌无效或已过期")
	}
	if !nc.opened.CompareAndSwap(false, true) {
		// 已有会话在用这条连接：只拒绝这个通道，不影响已有会话
		return nil, func() {}, errors.New("一条令牌连接只能打开一个会话，请重新连接")
	}
	closeConn := func() {
		if c, ok := ctx.Value(ssh.ContextKeyConn).(io.Closer); ok {
			_ = c.Close()
		}
	}
	t, err := service.NativeTokenService.Consume(nc.tok.ID)
	if err != nil {
		return nil, closeConn, err
	}
	untrack := service.NativeTokenService.Track(&t, closerFunc(closeConn))
	return &t, func() {
		untrack()
		closeConn()
	}, nil
}

// nativeCheck 连接时的检查，失败时记登录日志并返回给客户端的提示
func nativeCheck(tok *service.NativeToken, remoteAddr string) (*model.User, error) {
	user, err := service.NativeTokenService.CheckConnect(tok, remoteAddr)
	username := tok.ID
	if user != nil {
		username = user.Username
	}
	if err != nil {
		_ = service.UserService.SaveLoginLog(remoteAddr, nativeLoginAgent, username, false, false, "", err.Error())
		return nil, err
	}
	_ = service.UserService.SaveLoginLog(remoteAddr, nativeLoginAgent, username, true, false, utils.LongUUID(), "")
	return user, nil
}

// createNativeSession 按网页接入的同一套规则创建会话（资产授权、限定账号、授权策略的文件权限、命令过滤器）
func createNativeSession(remoteAddr string, tok *service.NativeToken, user *model.User, mode string) (*model.Session, error) {
	// 在令牌签发时的组织内建会话；用户已被移出该组织时拒绝
	if !service.OrgService.CanActIn(tok.OrgId, user.ID) {
		return nil, errors.New("您已不是该资产所在组织的成员")
	}
	ctx := orgctx.WithOrg(context.Background(), tok.OrgId)
	s, err := service.SessionService.Create(ctx, remoteAddr, tok.AssetId, tok.AccountId, mode, user)
	if err != nil {
		return nil, err
	}
	// 绑定了命令过滤器的 SSH 会话会被改成 native 模式（网页终端），这里保持原生客户端自己的模式
	if s.Mode != mode {
		if err := repository.SessionRepository.UpdateById(ctx, &model.Session{Mode: mode}, s.ID); err != nil {
			service.SessionService.FailUnused(s.ID, 0, err.Error())
			return nil, err
		}
		s.Mode = mode
	}
	return s, nil
}

// nativeSession 令牌认证的终端连接：直接接入令牌限定的资产与账号
func (sshd sshd) nativeSession(sess ssh.Session, tok *service.NativeToken) {
	if tok.Protocol != service.NativeProtocolSSH {
		_, _ = io.WriteString(sess, i18n.T("该连接令牌只能用于文件传输（SFTP）")+"\r\n")
		return
	}
	// 不接受附带命令（包括 ssh -t host cmd）：只提供交互式终端
	if _, _, isPty := sess.Pty(); !isPty || sess.RawCommand() != "" {
		_, _ = io.WriteString(sess, i18n.T("原生客户端只支持交互式终端，请不要在命令行附带要执行的命令")+"\r\n")
		return
	}
	tok, done, err := nativeBegin(sess.Context())
	defer done()
	if err != nil {
		_, _ = io.WriteString(sess, i18n.Msg(err.Error())+"\r\n")
		return
	}
	remoteAddr := remoteHost(sess.RemoteAddr())
	user, err := nativeCheck(tok, remoteAddr)
	if err != nil {
		_, _ = io.WriteString(sess, i18n.Msg(err.Error())+"\r\n")
		return
	}
	s, err := createNativeSession(remoteAddr, tok, user, nt.Terminal)
	if err != nil {
		_, _ = io.WriteString(sess, i18n.Msg(err.Error())+"\r\n")
		return
	}
	if err := sshd.gui.handleAccessAsset(sess, s.ID); err != nil {
		_, _ = io.WriteString(sess, i18n.Msg(err.Error())+"\r\n")
	}
}

// sftpSubsystem SFTP 子系统：只接受 SFTP 用途的令牌（普通用户登录的内置 SSH 没有 SFTP）
func (sshd sshd) sftpSubsystem(sess ssh.Session) {
	defer func() { _ = sess.Close() }()
	tok, ok := nativeTokenOf(sess.Context())
	if !ok || tok.Protocol != service.NativeProtocolSFTP {
		_, _ = fmt.Fprintln(sess.Stderr(), i18n.T("请在「我的资产」签发用于文件传输（SFTP）的连接令牌"))
		_ = sess.Exit(1)
		return
	}
	tok, done, err := nativeBegin(sess.Context())
	// done 在返回时（各分支已 Exit）关闭整条连接
	defer done()
	if err != nil {
		_, _ = fmt.Fprintln(sess.Stderr(), i18n.Msg(err.Error()))
		_ = sess.Exit(1)
		return
	}
	remoteAddr := remoteHost(sess.RemoteAddr())
	user, err := nativeCheck(tok, remoteAddr)
	if err != nil {
		_, _ = fmt.Fprintln(sess.Stderr(), i18n.Msg(err.Error()))
		_ = sess.Exit(1)
		return
	}
	s, err := createNativeSession(remoteAddr, tok, user, ModeSftp)
	if err != nil {
		_, _ = fmt.Fprintln(sess.Stderr(), i18n.Msg(err.Error()))
		_ = sess.Exit(1)
		return
	}
	if err := serveSftpProxy(sess, s.ID); err != nil && !errors.Is(err, io.EOF) {
		_, _ = fmt.Fprintln(sess.Stderr(), i18n.Msg(err.Error()))
		_ = sess.Exit(1)
		return
	}
	_ = sess.Exit(0)
}

// nativeSubsystems 注册 SFTP 子系统
func (sshd sshd) nativeSubsystems() ssh.Option {
	return func(srv *ssh.Server) error {
		if srv.SubsystemHandlers == nil {
			srv.SubsystemHandlers = map[string]ssh.SubsystemHandler{}
		}
		srv.SubsystemHandlers["sftp"] = sshd.sftpSubsystem
		return nil
	}
}
