// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

// Package dbproxy 数据库访问：网页 SQL / Redis 客户端、原生客户端代理（MySQL、PostgreSQL、Redis）与 SQL 审计。
//
// 两条接入路径都建立普通的会话记录（协议为 mysql / postgresql / redis，模式为 db 或 db-native），
// 登记到全局会话管理器，因此在线会话、实时监控、强制断开、空闲与授权失效断开都与 SSH 会话一致；
// 每条语句经命令过滤器检查后执行，写入 db_statements 审计表。浏览器与原生客户端都拿不到数据库的真实凭证：
// 原生客户端用控制台签发的短期令牌认证，代理再用资产账号连接上游。
package dbproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/config"
	"next-terminal/server/global/security"
	"next-terminal/server/log"
	"next-terminal/server/repository"
	"next-terminal/server/service"
)

const (
	// handshakeTimeout 客户端完成认证的时限
	handshakeTimeout = 30 * time.Second
	// maxNativeConns 代理同时处理的客户端连接上限
	maxNativeConns = 1024
)

var (
	proxyTLS   *tls.Config
	requireTLS bool // 客户端必须使用 TLS
	listenAddr = map[string]string{}
	connSlots  = make(chan struct{}, maxNativeConns)
)

// Serve 创建命令过滤器模板（仅首次），并按配置启动各协议的代理监听（未配置的协议不开启）
func Serve() {
	seedRuleTemplate()
	cfg := config.GlobalCfg.DbProxy
	if cfg == nil {
		return
	}
	if cfg.Cert != "" && cfg.Key != "" {
		cert, err := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
		if err != nil {
			log.Error("数据库代理加载 TLS 证书失败，客户端只能明文连接", log.NamedError("err", err))
		} else {
			proxyTLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		}
	}
	if cfg.RequireTLS {
		if proxyTLS == nil {
			log.Error("数据库代理配置了必须使用 TLS，但没有可用的证书，不开启代理")
			return
		}
		requireTLS = true
	}
	for protocol, addr := range map[string]string{nt.MySQL: cfg.MySQL, nt.PostgreSQL: cfg.PostgreSQL, nt.Redis: cfg.Redis} {
		if addr == "" {
			continue
		}
		var handler func(net.Conn)
		switch protocol {
		case nt.MySQL:
			handler = serveMySQL
		case nt.PostgreSQL:
			handler = servePostgres
		case nt.Redis:
			handler = serveRedis
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Error("数据库代理监听失败", log.String("协议", protocol), log.String("地址", addr), log.NamedError("err", err))
			continue
		}
		listenAddr[protocol] = addr
		log.Info("数据库代理已启动", log.String("协议", protocol), log.String("地址", addr))
		go acceptLoop(ln, handler)
	}
}

func acceptLoop(ln net.Listener, handler func(net.Conn)) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			log.Error("数据库代理停止接受连接", log.NamedError("err", err))
			return
		}
		host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
		if !security.GlobalSecurityManager.Allowed(host) {
			_ = conn.Close()
			continue
		}
		select {
		case connSlots <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		go func() {
			defer func() {
				<-connSlots
				_ = conn.Close()
				if r := recover(); r != nil {
					log.Error("数据库代理连接处理异常", log.Any("err", r))
				}
			}()
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetKeepAlive(true)
				_ = tc.SetKeepAlivePeriod(time.Minute)
			}
			handler(conn)
		}()
	}
}

// listenPort 协议代理的监听端口，未开启时为 0
func listenPort(protocol string) int {
	addr, ok := listenAddr[protocol]
	if !ok {
		return 0
	}
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}

var (
	errAuth         = errors.New("令牌无效或已过期")
	errNativeExport = errors.New("授权策略不允许下载（导出），不能使用客户端连接")
	errNeedTLS      = errors.New("数据库代理要求使用 TLS 连接")
	errUpstream     = errors.New("连接数据库失败，详情请联系管理员查看会话记录")
)

// openNative 令牌认证通过后：消耗一次令牌，检查用户与登录策略，建立会话并打开上游地址（经网关时建隧道）。
// database 为客户端指定的库，空表示资产的默认库。返回的 Live 尚未登记，调用方连上上游后 register，失败时 failNative。
func openNative(tok Token, clientIP, database string) (*Live, error) {
	if !tokens.Consume(tok.ID) {
		return nil, errAuth
	}
	user, err := repository.UserRepository.FindById(context.TODO(), tok.UserId)
	if err != nil || user.Status == nt.StatusDisabled {
		return nil, errAuth
	}
	if err := service.LoginPolicyService.Check(user.ID, clientIP); err != nil {
		return nil, err
	}
	if service.PasswordPolicyService.MustChange(&user) {
		return nil, errors.New("密码已过期或需要修改，请先登录网页修改密码。")
	}
	// 签发它的网页登录会话仍然有效、多因素认证与登录审批（与内置 SSH 的原生客户端令牌相同）
	if err := service.NativeBindingCheck(&user, tok.LoginToken, tok.MfaMethod, clientIP); err != nil {
		return nil, err
	}
	// 在令牌签发时的组织内建会话；用户已被移出该组织时拒绝（docs/MULTI_ORG.md）
	if !service.OrgService.CanActIn(tok.OrgId, user.ID) {
		return nil, errAuth
	}
	ctx := orgctx.WithOrg(context.Background(), tok.OrgId)
	// 授权（资产、账号、有效期）在每次连接时重新检查，签发令牌之后被取消的授权同样生效
	s, err := service.SessionService.Create(ctx, clientIP, tok.AssetId, tok.AccountId, nt.DbNativeMode, &user)
	if err != nil {
		return nil, err
	}
	// 会话一建立就登记（连上游可能要几秒），再确认一次登录会话：检查之后发生的作废（退出登录、改密等）不会漏掉——
	// 作废时会话记为已断开，register 时 MarkConnected 失败
	binding := tokenBinding{userId: tok.UserId, loginToken: tok.LoginToken, mfaMethod: tok.MfaMethod}
	tokens.track(s.ID, binding)
	fail := func(err error) (*Live, error) {
		tokens.untrack(s.ID)
		service.SessionService.FailUnused(s.ID, 801, err.Error())
		return nil, err
	}
	if err := service.NativeBindingCheck(&user, tok.LoginToken, tok.MfaMethod, clientIP); err != nil {
		return fail(err)
	}
	decrypted, err := service.SessionService.FindByIdAndDecrypt(ctx, s.ID)
	if err != nil {
		return fail(err)
	}
	// 原生客户端可以任意读取并保存数据，与导出等同：授权策略必须允许下载（导出）
	if decrypted.Download != "1" {
		return fail(errNativeExport)
	}
	l, err := prepare(decrypted, SourceNative)
	if err != nil {
		return fail(err)
	}
	l.binding = binding
	if database != "" {
		l.Target.Database = database
		l.SetDatabase(database)
	}
	return l, nil
}

// failNative 上游连接失败：关闭隧道，会话记为连接失败（原因写入会话记录与日志）。
// 返回给客户端的说明：上游的认证错误等细节不转给客户端
func failNative(l *Live, err error) error {
	tokens.untrack(l.Session.ID)
	l.Target.Close()
	service.SessionService.FailUnused(l.Session.ID, 801, "连接数据库失败："+err.Error())
	log.Warn("数据库代理连接上游失败", log.String("会话ID", l.Session.ID), log.String("协议", l.Session.Protocol), log.NamedError("err", err))
	return errUpstream
}

// closeOnce 返回只执行一次的关闭函数
func closeOnce(closers ...func() error) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			for _, c := range closers {
				_ = c()
			}
		})
	}
}

// nativeCheck 原生代理检查语句。命中复核规则、等待审批期间监视客户端连接：客户端断开时停止等待并撤回工单，
// 语句不再执行（否则客户端走后审批通过的语句仍会执行）。onWait 在开始等待时调用（可为空）
func nativeCheck(l *Live, conn net.Conn, r *bufio.Reader, stmt string, onWait func()) Verdict {
	return nativeWait(l, conn, r, onWait, func(ctx context.Context, waiting func(string, string)) Verdict {
		return l.Check(ctx, stmt, waiting)
	})
}

// nativeWait 在监视客户端连接的情况下执行 check（见 nativeCheck）
func nativeWait(l *Live, conn net.Conn, r *bufio.Reader, onWait func(), check func(ctx context.Context, waiting func(string, string)) Verdict) Verdict {
	ctx, cancel := context.WithCancel(l.Context())
	defer cancel()
	var stop func() bool
	v := check(ctx, func(string, string) {
		if onWait != nil {
			onWait()
		}
		stop = watchClient(conn, r, cancel)
	})
	if stop != nil && stop() && v.Blocked {
		v.Message = errClientFlood.Error()
	}
	return v
}

var errClientFlood = errors.New("等待复核期间客户端发来的数据过多，已取消，语句未执行")

// watchClient 在调用方不读取客户端的这段时间里监视连接，客户端断开时调用 cancel。
// 客户端可能已经把后续请求一并发来（PG 扩展协议的 Bind/Execute/Sync、Redis 流水线、MySQL 的 COM_QUIT），
// 所以不能在读到数据时就停止：不断 Peek 比已缓冲的多一个字节，直到出错为止——
// EOF 或其他错误表示客户端已断开，缓冲区满（客户端发来的数据超过缓冲大小）也取消等待。
// Peek 不取走数据，缓冲里的内容在复核结束后照常处理。
// 返回的 stop 用读超时打断 Peek 并等它退出，必须在调用方继续读取客户端之前调用（TLS 连接的读超时可以恢复）；
// stop 返回 true 表示因为缓冲区满而取消
func watchClient(conn net.Conn, r *bufio.Reader, cancel func()) (stop func() bool) {
	done := make(chan struct{})
	var flood bool
	go func() {
		defer close(done)
		for {
			_, err := r.Peek(r.Buffered() + 1)
			if err == nil {
				continue
			}
			var ne net.Error
			switch {
			case errors.Is(err, bufio.ErrBufferFull):
				flood = true
				cancel()
			case errors.As(err, &ne) && ne.Timeout():
				// stop 打断
			default:
				cancel()
			}
			return
		}
	}()
	return func() bool {
		_ = conn.SetReadDeadline(time.Now())
		<-done
		_ = conn.SetReadDeadline(time.Time{})
		return flood
	}
}
