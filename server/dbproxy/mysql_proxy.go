// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"next-terminal/server/api"
	"next-terminal/server/common/nt"
	"next-terminal/server/i18n"
)

// mysqlHandshakeLimit 客户端握手响应（含连接属性）的长度上限
const mysqlHandshakeLimit = 8 << 10

// serveMySQL 处理一个 MySQL 客户端连接：
// 以 caching_sha2_password（兼容 mysql_native_password）校验令牌，用资产账号连接上游，然后逐条命令转发并审计。
func serveMySQL(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	var client net.Conn = conn
	clientIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())

	var idb [4]byte
	_, _ = rand.Read(idb[:])
	nonce := newScramble()
	caps := uint32(proxyCaps)
	if proxyTLS != nil {
		caps |= clientSSL
	}
	if err := writeFrame(client, 0, buildHandshake(binary.LittleEndian.Uint32(idb[:])&0x7fffffff, nonce, caps)); err != nil {
		return
	}
	seq, p, err := readPacket(client, mysqlHandshakeLimit)
	if err != nil {
		return
	}
	if len(p) == 32 && proxyTLS != nil && binary.LittleEndian.Uint32(p)&clientSSL != 0 {
		tc := tls.Server(conn, proxyTLS)
		if err := tc.Handshake(); err != nil {
			return
		}
		client = tc
		if seq, p, err = readPacket(client, mysqlHandshakeLimit); err != nil {
			return
		}
	}
	next := seq + 1
	fail := func(code uint16, state, msg string) {
		_, _ = writePacket(client, next, errPacket(code, state, msg))
	}
	if requireTLS && client == conn {
		fail(3159, "HY000", i18n.T(errNeedTLS.Error()))
		return
	}
	resp, err := parseHandshakeResponse(p)
	if err != nil {
		fail(1043, "08S01", i18n.Msg(err.Error()))
		return
	}
	if !mysqlCollationAllowed(resp.charset) {
		// 多字节字符集（gbk、sjis、big5 等）里反斜杠可以是字符的第二个字节，会让代理与数据库对语句的理解不一致
		fail(1115, "42000", i18n.T("不支持客户端使用的字符集，请使用 utf8mb4"))
		return
	}
	denied := fmt.Sprintf("Access denied for user '%s' (%s)", resp.user, i18n.T(errAuth.Error()))
	tok, ok := tokens.Begin(resp.user, nt.MySQL)
	if !ok {
		fail(1045, "28000", denied)
		return
	}
	finished := false
	finish := func(success bool) {
		if !finished {
			finished = true
			tokens.Finish(tok.ID, success)
		}
	}
	defer finish(false)
	plugin, auth := resp.plugin, resp.auth
	if plugin != pluginNative && plugin != pluginCachingSha2 {
		// 客户端用了其他认证插件：要求它改用 caching_sha2_password 重新计算
		sw := append([]byte{0xfe}, pluginCachingSha2...)
		sw = append(sw, 0)
		sw = append(sw, nonce...)
		sw = append(sw, 0)
		if next, err = writePacket(client, next, sw); err != nil {
			return
		}
		if seq, auth, err = readPacket(client, 4096); err != nil {
			return
		}
		next, plugin = seq+1, pluginCachingSha2
	}
	if !verifyScramble(plugin, nonce, auth, tok.Secret) {
		finish(false)
		fail(1045, "28000", denied)
		return
	}
	finish(true)
	if plugin == pluginCachingSha2 {
		// fast_auth_success
		if next, err = writePacket(client, next, []byte{0x01, 0x03}); err != nil {
			return
		}
	}

	l, err := openNative(tok, clientIP, resp.database)
	if err != nil {
		code, state := uint16(1105), "HY000"
		if errors.Is(err, errAuth) {
			code, state = 1045, "28000"
		}
		fail(code, state, i18n.Msg(err.Error()))
		return
	}
	up, _, err := dialMySQL(l.Target, l.Target.Database, resp.caps, resp.charset)
	if err != nil {
		fail(2003, "HY000", i18n.T(failNative(l, err).Error()))
		return
	}
	closer := closeOnce(client.Close, up.Close)
	if err := l.register(nil, closer); err != nil {
		closer()
		failNative(l, err)
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if _, err := writePacket(client, next, okPayload(serverStatusAutocommit)); err != nil {
		l.End(api.TunnelClosed, "客户端已断开")
		return
	}
	reason := relayMySQL(l, client, up)
	l.End(api.Normal, reason)
}

// dialMySQL 以资产账号连接上游 MySQL 的 database 库（空为不指定），认证完成后返回连接与最终使用的认证插件
func dialMySQL(t *Target, database string, clientCaps uint32, charset byte) (net.Conn, string, error) {
	raw, err := net.DialTimeout("tcp", t.Addr(), 10*time.Second)
	if err != nil {
		return nil, "", err
	}
	conn, plugin, err := mysqlLogin(raw, t, database, clientCaps, charset)
	if err != nil {
		_ = raw.Close()
		return nil, "", err
	}
	return conn, plugin, nil
}

var (
	errMySQLFullAuth = errors.New("数据库要求完整认证（服务器缓存中没有该账号）：请把资产的 TLS 设为校验证书，或在资产上填写服务器公钥")
	errMySQLSha256   = errors.New("该账号使用 sha256_password 认证：请把资产的 TLS 设为校验证书，或在资产上填写服务器公钥")
	errMySQLClear    = errors.New("数据库要求明文密码认证：请把资产的 TLS 设为校验证书")
)

// mysqlLogin 在已建立的 TCP 连接上完成上游认证。
// 明文密码（mysql_clear_password、sha256_password 与 caching_sha2_password 的完整认证）只在校验证书的 TLS 上发送；
// 否则用资产上填写的服务器公钥加密，不向服务器索取公钥（明文或未校验的连接上取到的公钥可能是中间人的）。
func mysqlLogin(raw net.Conn, t *Target, database string, clientCaps uint32, charset byte) (net.Conn, string, error) {
	_ = raw.SetDeadline(time.Now().Add(20 * time.Second))
	seq, p, err := readPacket(raw, 1<<16)
	if err != nil {
		return nil, "", err
	}
	h, err := parseHandshake(p)
	if err != nil {
		return nil, "", err
	}
	if h.caps&clientProtocol41 == 0 {
		return nil, "", errors.New("数据库版本过旧（不支持 Protocol 4.1）")
	}
	caps := clientCaps&h.caps&relayCaps | clientProtocol41
	caps |= h.caps & (clientSecureConn | clientPluginAuth | clientPluginAuthLenEnc)
	if database != "" && h.caps&clientConnectWithDB != 0 {
		caps |= clientConnectWithDB
	}
	if charset == 0 {
		charset = 45
	}
	var conn net.Conn = raw
	next := seq + 1
	if cfg := t.TLSConfig(); cfg != nil {
		if h.caps&clientSSL == 0 {
			return nil, "", errors.New("数据库不支持 TLS 连接")
		}
		caps |= clientSSL
		if next, err = writePacket(raw, next, sslRequest(caps, charset)); err != nil {
			return nil, "", err
		}
		tc := tls.Client(raw, cfg)
		if err := tc.Handshake(); err != nil {
			return nil, "", err
		}
		conn = tc
	}
	a := mysqlAuth{password: t.Password, verified: t.TLSConfig() != nil && t.Verified(), publicKey: t.PublicKey}
	plugin := h.plugin
	if plugin == "" {
		plugin = pluginNative
	}
	nonce := h.nonce
	auth, err := a.data(plugin, nonce)
	if err != nil {
		return nil, "", err
	}
	if next, err = writePacket(conn, next, buildHandshakeResponse(caps, charset, t.Username, auth, database, plugin)); err != nil {
		return nil, "", err
	}
	for {
		seq, p, err := readPacket(conn, 1<<20)
		if err != nil {
			return nil, "", err
		}
		next = seq + 1
		if len(p) == 0 {
			return nil, "", errors.New("认证响应为空")
		}
		var out []byte
		switch {
		case p[0] == 0x00:
			_ = raw.SetDeadline(time.Time{})
			return conn, plugin, nil
		case p[0] == 0xff:
			return nil, "", errors.New(errPacketMessage(p))
		case p[0] == 0xfe:
			if len(p) == 1 {
				return nil, "", errors.New("数据库要求旧式密码认证，不支持")
			}
			rest := p[1:]
			i := strings.IndexByte(string(rest), 0)
			if i < 0 {
				return nil, "", errors.New("认证切换包格式错误")
			}
			plugin = string(rest[:i])
			nonce = rest[i+1:]
			if len(nonce) > 0 && nonce[len(nonce)-1] == 0 {
				nonce = nonce[:len(nonce)-1]
			}
			if out, err = a.data(plugin, nonce); err != nil {
				return nil, "", err
			}
		case p[0] == 0x01 && plugin == pluginCachingSha2 && len(p) >= 2 && p[1] == 0x03:
			continue // 快速认证成功，后面是 OK 包
		case p[0] == 0x01 && plugin == pluginCachingSha2 && len(p) >= 2 && p[1] == 0x04:
			if out, err = a.full(nonce, errMySQLFullAuth); err != nil {
				return nil, "", err
			}
		default:
			return nil, "", fmt.Errorf("无法处理的认证响应（0x%02x）", p[0])
		}
		if next, err = writePacket(conn, next, out); err != nil {
			return nil, "", err
		}
	}
}

// mysqlAuth 上游认证用的凭证与连接的安全程度
type mysqlAuth struct {
	password  string
	verified  bool   // 校验证书的 TLS
	publicKey string // 资产上填写的服务器公钥（PEM）
}

// data 认证插件的首个响应
func (a mysqlAuth) data(plugin string, nonce []byte) ([]byte, error) {
	switch plugin {
	case pluginNative:
		return scrambleNative(nonce, a.password), nil
	case pluginCachingSha2:
		return scrambleSha2(nonce, a.password), nil
	case pluginClear:
		if !a.verified {
			return nil, errMySQLClear
		}
		return append([]byte(a.password), 0), nil
	case pluginSha256:
		if a.password == "" {
			return []byte{0}, nil
		}
		return a.full(nonce, errMySQLSha256)
	}
	return nil, fmt.Errorf("不支持的认证插件 %s", plugin)
}

// full 发送完整密码：校验证书的 TLS 上直接发送，否则用填写的服务器公钥加密；两者都没有时返回 refuse
func (a mysqlAuth) full(nonce []byte, refuse error) ([]byte, error) {
	if a.verified {
		return append([]byte(a.password), 0), nil
	}
	if strings.TrimSpace(a.publicKey) != "" {
		return encryptPassword([]byte(a.publicKey), nonce, a.password)
	}
	return nil, refuse
}

// mysqlRelay 一条代理连接上的命令转发与审计
type mysqlRelay struct {
	l      *Live
	client net.Conn
	cr     *bufio.Reader
	cw     *bufio.Writer
	ur     *bufio.Reader
	uw     io.Writer
	stmts  map[uint32]*mysqlStmt
}

// mysqlStmt 协议层预备语句：预备时的检查结论（命中复核、告警规则时每次执行另行处理）、参数个数、
// 上次绑定的参数类型与已用长数据发送的参数
type mysqlStmt struct {
	text   string
	v      Verdict
	params int
	types  []byte
	long   map[uint16]bool
}

// maxPrepared 每个连接保存的预备语句数上限
const maxPrepared = 10000

// relayMySQL 逐条读取客户端命令：检查、转发、读取完整响应并记入审计。返回会话结束的原因
func relayMySQL(l *Live, client, up net.Conn) string {
	r := &mysqlRelay{
		l:      l,
		client: client,
		cr:     bufio.NewReaderSize(client, 64<<10),
		cw:     bufio.NewWriterSize(client, 64<<10),
		ur:     bufio.NewReaderSize(up, 64<<10),
		uw:     up,
		stmts:  map[uint32]*mysqlStmt{},
	}
	for {
		_, cmd, err := readPacket(r.cr, maxCommandBytes)
		if err != nil {
			return "客户端断开"
		}
		if !l.Alive() {
			return "会话已关闭"
		}
		if len(cmd) == 0 {
			continue
		}
		if err := r.command(cmd); err != nil {
			if errors.Is(err, errUpstreamClosed) {
				return "数据库连接已断开"
			}
			return "客户端断开"
		}
		if err := r.cw.Flush(); err != nil {
			return "客户端断开"
		}
	}
}

var errUpstreamClosed = errors.New("upstream closed")

var errQuit = errors.New("quit")

func (r *mysqlRelay) deny(msg string) error {
	_, err := writePacket(r.cw, 1, errPacket(1142, "42000", i18n.Msg(msg)))
	return err
}

func (r *mysqlRelay) forward(cmd []byte) error {
	if _, err := writePacket(r.uw, 0, cmd); err != nil {
		return errUpstreamClosed
	}
	return nil
}

// check 执行前检查；拦截时回复错误并记入审计，返回的 Verdict.Blocked 为 true。
// 命中复核规则时在这里等待审批（客户端的这条请求随之等待），通过后按审批过的文本发送
func (r *mysqlRelay) check(stmt string) (Verdict, error) {
	v := nativeCheck(r.l, r.client, r.cr, stmt, nil)
	if v.Blocked {
		r.l.Record(Exec{Statement: stmt, Action: v.Action, Blocked: true, Rows: -1, Error: v.Message, Review: v.Review})
		return v, r.deny(v.Message)
	}
	return v, nil
}

// rewrite 复核通过的文本与客户端发来的不同时，按审批过的文本重新组装命令
func rewrite(cmd []byte, stmt string, v Verdict) []byte {
	if v.Statement == stmt {
		return cmd
	}
	return append([]byte{cmd[0]}, v.Statement...)
}

func (r *mysqlRelay) command(cmd []byte) error {
	switch cmd[0] {
	case comQuit:
		return errQuit
	case comQuery, comInitDB:
		stmt := string(cmd[1:])
		if cmd[0] == comInitDB {
			stmt = "USE " + quoteMySQLIdent(string(cmd[1:]))
		}
		v, err := r.check(stmt)
		if v.Blocked {
			return err
		}
		if cmd[0] == comQuery {
			cmd, stmt = rewrite(cmd, stmt, v), v.Statement
		}
		start := time.Now()
		if err := r.forward(cmd); err != nil {
			return err
		}
		res, err := r.readResult()
		if err != nil {
			return err
		}
		if res.err == "" {
			if cmd[0] == comInitDB {
				r.l.SetDatabase(string(cmd[1:]))
			} else if db, ok := useTarget(stmt); ok {
				r.l.SetDatabase(db)
			}
		}
		r.l.Record(Exec{Statement: stmt, Action: v.Action, Review: v.Review, Rows: res.count(), Duration: time.Since(start), Error: res.err})
		return nil
	case comStmtPrepare:
		if len(r.stmts) >= maxPrepared {
			return r.deny("预备语句过多，请先关闭不再使用的预备语句")
		}
		stmt := string(cmd[1:])
		v := r.l.CheckPrepare(stmt)
		if v.Blocked {
			r.l.Record(Exec{Statement: stmt, Action: v.Action, Blocked: true, Rows: -1, Error: v.Message, Review: v.Review})
			return r.deny(v.Message)
		}
		cmd = rewrite(cmd, stmt, v)
		if err := r.forward(cmd); err != nil {
			return err
		}
		return r.readPrepare(v)
	case comStmtExecute:
		if len(cmd) < 10 {
			return r.deny("命令格式错误")
		}
		id := binary.LittleEndian.Uint32(cmd[1:])
		ps := r.stmts[id]
		if ps == nil {
			return r.deny("预备语句不存在")
		}
		stmt := ps.text
		var v Verdict
		if ps.v.Deferred {
			// 命中复核或告警规则的预备语句：每次执行带这次的参数单独复核或告警，审计各记各的结果
			params, types, err := mysqlExecuteParams(cmd, ps.params, ps.types, ps.long)
			if err != nil {
				r.l.Record(Exec{Statement: stmt, Action: ps.v.Action, Blocked: true, Rows: -1, Error: err.Error()})
				return r.deny(err.Error())
			}
			ps.types = types
			v = nativeWait(r.l, r.client, r.cr, nil, func(ctx context.Context, waiting func(string, string)) Verdict {
				return r.l.CheckExecute(ctx, ps.v, params, waiting)
			})
			stmt = v.Statement
			if v.Blocked {
				r.l.Record(Exec{Statement: stmt, Action: v.Action, Blocked: true, Rows: -1, Error: v.Message, Review: v.Review})
				return r.deny(v.Message)
			}
		}
		ps.long = nil // 执行后长数据清空
		start := time.Now()
		if err := r.forward(cmd); err != nil {
			return err
		}
		res, err := r.readResult()
		if err != nil {
			return err
		}
		r.l.Record(Exec{Statement: stmt, Action: v.Action, Rows: res.count(), Duration: time.Since(start), Error: res.err, Review: v.Review})
		return nil
	case comStmtClose:
		if len(cmd) >= 5 {
			delete(r.stmts, binary.LittleEndian.Uint32(cmd[1:]))
		}
		return r.forward(cmd) // 没有响应
	case comStmtSendLongData:
		// 没有响应；参数内容不记录，只记录长度
		if len(cmd) >= 7 {
			id := binary.LittleEndian.Uint32(cmd[1:])
			param := binary.LittleEndian.Uint16(cmd[5:])
			if ps := r.stmts[id]; ps != nil {
				if ps.long == nil {
					ps.long = map[uint16]bool{}
				}
				ps.long[param] = true
			}
			r.l.Record(Exec{Statement: fmt.Sprintf("-- send long data: parameter %d, %d bytes\n%s", param, len(cmd)-7, r.prepared(id)), Rows: -1})
		}
		return r.forward(cmd)
	case comProcessKill:
		if len(cmd) < 5 {
			return r.deny("命令格式错误")
		}
		stmt := fmt.Sprintf("KILL %d", binary.LittleEndian.Uint32(cmd[1:]))
		if v, err := r.check(stmt); v.Blocked {
			return err
		}
		return r.single(cmd)
	case comSetOption:
		// 0 为开启多语句：代理不允许（一个 COM_QUERY 只能是一条语句），1 为关闭
		if len(cmd) < 3 || binary.LittleEndian.Uint16(cmd[1:]) != 1 {
			return r.deny("数据库代理不支持多语句模式")
		}
		return r.single(cmd)
	case comStmtReset:
		if len(cmd) >= 5 {
			if ps := r.stmts[binary.LittleEndian.Uint32(cmd[1:])]; ps != nil {
				ps.long = nil
			}
		}
		return r.single(cmd)
	case comResetConnection:
		clear(r.stmts) // 服务端释放全部预备语句
		return r.single(cmd)
	case comPing, comStatistics, comDebug:
		return r.single(cmd)
	case comRefresh:
		if v, err := r.check("FLUSH"); v.Blocked {
			return err
		}
		return r.single(cmd)
	case comFieldList:
		table, _, _ := strings.Cut(string(cmd[1:]), "\x00")
		stmt := "SHOW COLUMNS FROM " + quoteMySQLIdent(table)
		v, err := r.check(stmt)
		if v.Blocked {
			return err
		}
		start := time.Now()
		if err := r.forward(cmd); err != nil {
			return err
		}
		var rows int64
		errText := ""
		for {
			p, err := forwardPacket(r.ur, r.cw)
			if err != nil {
				return errUpstreamClosed
			}
			if len(p) == 0 || isEOF(p) {
				break
			}
			if p[0] == 0xff {
				errText = errPacketMessage(p)
				break
			}
			rows++
		}
		r.l.Record(Exec{Statement: stmt, Action: v.Action, Review: v.Review, Rows: rows, Duration: time.Since(start), Error: errText})
		return nil
	case comStmtFetch:
		if len(cmd) < 5 {
			return r.deny("命令格式错误")
		}
		stmt := "-- fetch\n" + r.prepared(binary.LittleEndian.Uint32(cmd[1:]))
		start := time.Now()
		if err := r.forward(cmd); err != nil {
			return err
		}
		var rows int64
		errText := ""
		for {
			p, err := forwardPacket(r.ur, r.cw)
			if err != nil {
				return errUpstreamClosed
			}
			if len(p) == 0 || isEOF(p) {
				break
			}
			if p[0] == 0xff {
				errText = errPacketMessage(p)
				break
			}
			rows++
		}
		r.l.Record(Exec{Statement: stmt, Rows: rows, Duration: time.Since(start), Error: errText})
		return nil
	case comProcessInfo:
		stmt := "SHOW PROCESSLIST"
		v, err := r.check(stmt)
		if v.Blocked {
			return err
		}
		start := time.Now()
		if err := r.forward(cmd); err != nil {
			return err
		}
		res, err := r.readResult()
		if err != nil {
			return err
		}
		r.l.Record(Exec{Statement: stmt, Action: v.Action, Review: v.Review, Rows: res.count(), Duration: time.Since(start), Error: res.err})
		return nil
	}
	// COM_CHANGE_USER（换成其他数据库账号）、复制与 binlog 相关命令等不经代理转发
	return r.deny(fmt.Sprintf("数据库代理不支持该命令（%s）", fmt.Sprintf("0x%02x", cmd[0])))
}

// single 转发只有一个响应包的命令
func (r *mysqlRelay) single(cmd []byte) error {
	if err := r.forward(cmd); err != nil {
		return err
	}
	if _, err := forwardPacket(r.ur, r.cw); err != nil {
		return errUpstreamClosed
	}
	return nil
}

type mysqlResult struct {
	rows      int64
	affected  int64
	resultSet bool
	err       string
}

func (m mysqlResult) count() int64 {
	if m.resultSet {
		return m.rows
	}
	return m.affected
}

// readResult 转发 COM_QUERY / COM_STMT_EXECUTE 的完整响应（可能有多个结果集），统计行数与错误
func (r *mysqlRelay) readResult() (mysqlResult, error) {
	var res mysqlResult
	for {
		p, err := forwardPacket(r.ur, r.cw)
		if err != nil || len(p) == 0 {
			return res, errUpstreamClosed
		}
		switch p[0] {
		case 0x00:
			aff, status := okPacket(p)
			res.affected += int64(aff)
			if status&serverMoreResultsExists == 0 {
				return res, nil
			}
			continue
		case 0xff:
			res.err = errPacketMessage(p)
			return res, nil
		case 0xfb:
			// LOAD DATA LOCAL：代理没有声明该能力，客户端会拒绝；后面还有服务器的 OK / ERR
			continue
		}
		res.resultSet = true
		cols, n := lenEncInt(p)
		if n == 0 {
			return res, errUpstreamClosed
		}
		for i := uint64(0); i < cols; i++ {
			if _, err := forwardPacket(r.ur, r.cw); err != nil {
				return res, errUpstreamClosed
			}
		}
		eof, err := forwardPacket(r.ur, r.cw)
		if err != nil {
			return res, errUpstreamClosed
		}
		if isEOF(eof) && eofStatus(eof)&serverStatusCursor != 0 {
			return res, nil // 游标：行由 COM_STMT_FETCH 取回
		}
		more := false
	rows:
		for {
			p, err := forwardPacket(r.ur, r.cw)
			if err != nil || len(p) == 0 {
				return res, errUpstreamClosed
			}
			switch {
			case isEOF(p):
				more = eofStatus(p)&serverMoreResultsExists != 0
				break rows
			case p[0] == 0xff:
				res.err = errPacketMessage(p)
				return res, nil
			default:
				res.rows++
			}
		}
		if !more {
			return res, nil
		}
	}
}

// readPrepare 转发 COM_STMT_PREPARE 的响应，记下语句 ID、预备时的检查结论与参数个数（执行时复核、写入审计）
func (r *mysqlRelay) readPrepare(v Verdict) error {
	p, err := forwardPacket(r.ur, r.cw)
	if err != nil || len(p) == 0 {
		return errUpstreamClosed
	}
	if p[0] != 0x00 || len(p) < 9 {
		return nil
	}
	id := binary.LittleEndian.Uint32(p[1:])
	cols := int(binary.LittleEndian.Uint16(p[5:]))
	params := int(binary.LittleEndian.Uint16(p[7:]))
	for _, n := range []int{params, cols} {
		if n == 0 {
			continue
		}
		for i := 0; i <= n; i++ { // n 个定义加一个 EOF
			if _, err := forwardPacket(r.ur, r.cw); err != nil {
				return errUpstreamClosed
			}
		}
	}
	r.stmts[id] = &mysqlStmt{text: v.Statement, v: v, params: params}
	return nil
}

// useTarget USE 语句切换到的库
func useTarget(stmt string) (string, bool) {
	f := strings.Fields(Normalize(nt.MySQL, stmt))
	if len(f) < 2 || !strings.EqualFold(f[0], "USE") {
		return "", false
	}
	db := strings.TrimRight(f[1], ";")
	if len(db) >= 2 && db[0] == '`' && db[len(db)-1] == '`' {
		db = strings.ReplaceAll(db[1:len(db)-1], "``", "`")
	}
	return db, true
}

// prepared 预备语句的原文（审计用）；不是经代理准备的语句时为占位说明
func (r *mysqlRelay) prepared(id uint32) string {
	if ps, ok := r.stmts[id]; ok {
		return ps.text
	}
	return fmt.Sprintf("-- prepared statement #%d", id)
}
