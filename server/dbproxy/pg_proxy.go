// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"next-terminal/server/api"
	"next-terminal/server/common/nt"
	"next-terminal/server/i18n"

	"github.com/jackc/pgx/v5/pgconn"
)

// servePostgres 处理一个 PostgreSQL 客户端连接：以 SCRAM-SHA-256 校验令牌，用资产账号连接上游，然后转发并审计。
func servePostgres(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	var client net.Conn = conn
	clientIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	secure := false

	var (
		code uint32
		body []byte
		err  error
	)
	for attempt := 0; ; attempt++ {
		if attempt > 3 {
			return
		}
		if code, body, err = readStartup(client); err != nil {
			return
		}
		switch code {
		case pgSSLRequest:
			if proxyTLS != nil && !secure {
				if _, err := client.Write([]byte{'S'}); err != nil {
					return
				}
				tc := tls.Server(conn, proxyTLS)
				if err := tc.Handshake(); err != nil {
					return
				}
				client, secure = tc, true
			} else if _, err := client.Write([]byte{'N'}); err != nil {
				return
			}
			continue
		case pgGSSENCRequest:
			if _, err := client.Write([]byte{'N'}); err != nil {
				return
			}
			continue
		case pgCancelRequest:
			forwardCancel(body)
			return
		}
		break
	}
	if code>>16 != 3 {
		_ = writePgMessage(client, 'E', pgErrorBody("FATAL", "0A000", "unsupported frontend protocol"))
		return
	}
	params := parseStartupParams(body)
	fail := func(code, msg string) {
		_ = writePgMessage(client, 'E', pgErrorBody("FATAL", code, msg))
	}
	if requireTLS && !secure {
		fail("28000", i18n.T(errNeedTLS.Error()))
		return
	}
	if v := strings.ToLower(params["replication"]); v != "" && v != "false" && v != "off" && v != "0" && v != "no" {
		fail("0A000", i18n.T("数据库代理不支持复制连接"))
		return
	}
	// 客户端请求了 3.0 以上的小版本或 _pq_ 扩展：告知只支持 3.0
	var unknown []string
	for k := range params {
		if strings.HasPrefix(k, "_pq_.") {
			unknown = append(unknown, k)
		}
	}
	if code&0xffff != 0 || len(unknown) > 0 {
		sort.Strings(unknown)
		b := binary.BigEndian.AppendUint32(nil, 0)
		b = binary.BigEndian.AppendUint32(b, uint32(len(unknown)))
		for _, k := range unknown {
			b = append(append(b, k...), 0)
		}
		if err := writePgMessage(client, 'v', b); err != nil {
			return
		}
	}

	user := params["user"]
	database := params["database"]
	if database == user {
		database = "" // 客户端未指定库时默认库名等于用户名：改用资产的默认库
	}
	denied := fmt.Sprintf("password authentication failed for user \"%s\" (%s)", user, i18n.T(errAuth.Error()))
	tok, ok := tokens.Begin(user, nt.PostgreSQL)
	if !ok {
		// 仍走完 SCRAM 流程，不让客户端区分“用户不存在”和“密码错误”
		_, _ = scramServer(client, randomString(24))
		fail("28P01", denied)
		return
	}
	verified, err := scramServer(client, tok.Secret)
	tokens.Finish(tok.ID, verified && err == nil)
	if err != nil {
		fail("28000", i18n.Msg(err.Error()))
		return
	}
	if !verified {
		fail("28P01", denied)
		return
	}

	l, err := openNative(tok, clientIP, database)
	if err != nil {
		fail("28000", i18n.Msg(err.Error()))
		return
	}
	runtime := map[string]string{}
	for k, v := range params {
		if k != "user" && k != "database" && k != "replication" && !strings.HasPrefix(k, "_pq_.") {
			runtime[k] = v
		}
	}
	if runtime["application_name"] == "" {
		runtime["application_name"] = "rst-bastion"
	}
	hj, err := dialPostgres(l.Target, runtime)
	if err != nil {
		fail("08006", i18n.T(failNative(l, err).Error()))
		return
	}
	l.SetDatabase(hj.Config.Database)
	up := hj.Conn

	// 给客户端一个代理自己的取消密钥，取消请求由代理换成上游的密钥转发
	var key [8]byte
	_, _ = rand.Read(key[:])
	key[0] &= 0x7f
	cancels.Store(string(key[:]), cancelTarget{target: l.Target, pid: hj.PID, secret: hj.SecretKey})
	defer cancels.Delete(string(key[:]))

	var hello []byte
	hello = append(hello, pgMessage('R', pgInt32(0))...)
	names := make([]string, 0, len(hj.ParameterStatuses))
	for k := range hj.ParameterStatuses {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		hello = append(hello, pgMessage('S', append(append(append([]byte(k), 0), hj.ParameterStatuses[k]...), 0))...)
	}
	hello = append(hello, pgMessage('K', key[:])...)
	tx := hj.TxStatus
	if tx == 0 {
		tx = 'I'
	}
	hello = append(hello, pgMessage('Z', []byte{tx})...)

	closer := closeOnce(client.Close, up.Close)
	if err := l.register(nil, closer); err != nil {
		closer()
		failNative(l, err)
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if _, err := client.Write(hello); err != nil {
		l.End(api.TunnelClosed, "客户端已断开")
		return
	}
	reason := relayPostgres(l, client, up)
	l.End(api.Normal, reason)
}

// dialPostgres 以资产账号连接上游并接管连接（认证、TLS 由 pgconn 完成）
func dialPostgres(t *Target, runtime map[string]string) (*pgconn.HijackedConn, error) {
	cfg, err := pgconn.ParseConfig("")
	if err != nil {
		return nil, err
	}
	cfg.Host = t.Host
	cfg.Port = uint16(t.Port)
	cfg.User = t.Username
	cfg.Password = t.Password
	cfg.Database = t.Database
	if cfg.Database == "" {
		cfg.Database = t.Username
	}
	cfg.TLSConfig = t.TLSConfig()
	cfg.Fallbacks = nil
	cfg.AfterNetConnect = t.pgAuthPolicy().afterNetConnect
	cfg.ConnectTimeout = 10 * time.Second
	cfg.RuntimeParams = runtime
	cfg.MaxProtocolVersion = "3.0"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := pgconn.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	hj, err := conn.Hijack()
	if err != nil {
		_ = conn.Close(ctx)
		return nil, err
	}
	return hj, nil
}

type cancelTarget struct {
	target *Target
	pid    uint32
	secret []byte
}

var cancels sync.Map

// forwardCancel 把客户端的取消请求换成上游的进程号与密钥转发
func forwardCancel(body []byte) {
	if len(body) != 8 {
		return
	}
	v, ok := cancels.Load(string(body))
	if !ok {
		return
	}
	ct := v.(cancelTarget)
	conn, err := net.DialTimeout("tcp", ct.target.Addr(), 10*time.Second)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	var w io.Writer = conn
	if cfg := ct.target.TLSConfig(); cfg != nil {
		if _, err := conn.Write(append(pgInt32(8), pgInt32(pgSSLRequest)...)); err != nil {
			return
		}
		var b [1]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil || b[0] != 'S' {
			return
		}
		tc := tls.Client(conn, cfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		w = tc
	}
	msg := pgInt32(uint32(12 + len(ct.secret)))
	msg = binary.BigEndian.AppendUint32(msg, pgCancelRequest)
	msg = binary.BigEndian.AppendUint32(msg, ct.pid)
	msg = append(msg, ct.secret...)
	_, _ = w.Write(msg)
}

// pgPending 等待上游响应的语句
type pgPending struct {
	extended bool // 扩展协议的 Execute（遇到第一个完成类消息即结束）；否则为简单查询（到 ReadyForQuery 结束）
	stmt     string
	action   string
	blocked  bool
	review   string
	msg      string // 拦截原因
	start    time.Time
	rows     int64
	dataRows int64
	err      string
}

type pgStatement struct {
	text    string
	action  string
	blocked bool
	review  string
	msg     string
	// v Parse 时的检查结论（Deferred 时每次 Bind 另行复核或告警）；oids Parse 声明的参数类型
	v    Verdict
	oids []uint32
	// bindFailed 这个 portal 的 Bind 已改写为失败（拦截）
	bindFailed bool
}

type pgRelay struct {
	l          *Live
	client     net.Conn
	cr         *bufio.Reader // 客户端的读取缓冲（只在 fromClient 的协程里使用）
	mu         sync.Mutex
	pending    []*pgPending
	statements map[string]pgStatement
	portals    map[string]pgStatement
}

// relayPostgres 双向转发：客户端的语句先经过滤器检查（拦截的改写成报错语句），上游的响应用来统计行数与错误。
func relayPostgres(l *Live, client, up net.Conn) string {
	r := &pgRelay{l: l, client: client, statements: map[string]pgStatement{}, portals: map[string]pgStatement{}}
	done := make(chan string, 2)
	r.cr = bufio.NewReaderSize(client, 64<<10)
	go func() { done <- r.fromClient(r.cr, up) }()
	go func() { done <- r.fromUpstream(bufio.NewReaderSize(up, 64<<10), client) }()
	reason := <-done
	_ = client.Close()
	_ = up.Close()
	r.finishAll("会话结束，未完成")
	return reason
}

func (r *pgRelay) push(p *pgPending) {
	r.mu.Lock()
	r.pending = append(r.pending, p)
	r.mu.Unlock()
}

func (r *pgRelay) record(p *pgPending) {
	rows := p.rows
	if rows < 0 && p.dataRows > 0 {
		rows = p.dataRows
	}
	e := Exec{Statement: p.stmt, Action: p.action, Blocked: p.blocked, Review: p.review, Rows: rows, Duration: time.Since(p.start), Error: p.err}
	if p.blocked {
		e.Error = cmp.Or(p.msg, BlockedMessage)
	}
	r.l.Record(e)
}

func (r *pgRelay) finishAll(reason string) {
	r.mu.Lock()
	left := r.pending
	r.pending = nil
	r.mu.Unlock()
	for _, p := range left {
		if p.err == "" && p.rows < 0 && p.dataRows == 0 && !p.blocked {
			p.err = reason
		}
		r.record(p)
	}
}

// check 检查语句；拦截时返回改写后的语句（执行时报错）。命中复核规则时在这里等待审批（客户端的请求随之等待），
// 通过后 text 为审批过的文本，调用方按它转发
func (r *pgRelay) check(stmt string) (pgStatement, string) {
	if r.executesDeferred(stmt) {
		return pgStatement{text: stmt, blocked: true, msg: errPgSQLExecute.Error()}, pgBlockedSQL(i18n.Msg(errPgSQLExecute.Error()))
	}
	v := nativeCheck(r.l, r.client, r.cr, stmt, nil)
	s := pgStatement{text: v.Statement, action: v.Action, blocked: v.Blocked, review: v.Review, msg: v.Message}
	if v.Blocked {
		s.text = stmt
		return s, pgBlockedSQL(i18n.Msg(v.Message))
	}
	return s, ""
}

func (r *pgRelay) fromClient(cr *bufio.Reader, up io.Writer) string {
	uw := bufio.NewWriterSize(up, 64<<10)
	for {
		typ, n, err := readPgHeader(cr)
		if err != nil {
			return "客户端断开"
		}
		if !r.l.Alive() {
			return "会话已关闭"
		}
		switch typ {
		case 'Q', 'P', 'B', 'E', 'C', 'F':
			if n > maxCommandBytes {
				return "客户端消息过大"
			}
			body, err := readBody(cr, n)
			if err != nil {
				return "客户端断开"
			}
			typ, body = r.inspect(typ, body)
			if _, err := uw.Write(pgMessage(typ, body)); err != nil {
				return "数据库连接已断开"
			}
		case 'X':
			return "客户端断开"
		default:
			// 其余消息（Sync、Flush、Describe、CopyData 等）原样转发，不整体缓存
			var h [5]byte
			h[0] = typ
			binary.BigEndian.PutUint32(h[1:], uint32(n+4))
			if _, err := uw.Write(h[:]); err != nil {
				return "数据库连接已断开"
			}
			if _, err := io.CopyN(uw, cr, int64(n)); err != nil {
				return "客户端断开"
			}
		}
		// 客户端缓冲区里没有更多数据时立即发出
		if cr.Buffered() == 0 {
			if err := uw.Flush(); err != nil {
				return "数据库连接已断开"
			}
		}
	}
}

// inspect 处理带语句的消息，返回实际转发的消息
func (r *pgRelay) inspect(typ byte, body []byte) (byte, []byte) {
	switch typ {
	case 'Q':
		stmt, _, _ := cstring(body)
		s, rewrite := r.check(stmt)
		r.push(&pgPending{stmt: s.text, action: s.action, blocked: s.blocked, review: s.review, msg: s.msg, start: time.Now(), rows: -1})
		if rewrite != "" {
			return 'Q', append([]byte(rewrite), 0)
		}
		if s.text != stmt {
			return 'Q', append([]byte(s.text), 0)
		}
	case 'P':
		name, rest, ok := cstring(body)
		if !ok {
			return typ, body
		}
		stmt, params, ok := cstring(rest)
		if !ok {
			return typ, body
		}
		var v Verdict
		r.mu.Lock()
		full := len(r.statements) >= maxPrepared && name != ""
		r.mu.Unlock()
		switch {
		case full:
			v = Verdict{Blocked: true, Statement: stmt, Message: "预备语句过多，请先关闭不再使用的预备语句"}
		case r.executesDeferred(stmt):
			v = Verdict{Blocked: true, Statement: stmt, Message: errPgSQLExecute.Error()}
		default:
			v = r.l.CheckPrepare(stmt)
		}
		s := pgStatement{text: v.Statement, action: v.Action, blocked: v.Blocked, review: v.Review, msg: v.Message, v: v, oids: pgParseTypes(params)}
		if v.Blocked {
			s.text = stmt
		}
		r.mu.Lock()
		if !full {
			r.statements[name] = s
		}
		r.mu.Unlock()
		if v.Blocked {
			b := append([]byte(name), 0)
			b = append(b, pgBlockedSQL(i18n.Msg(v.Message))...)
			return 'P', append(b, 0, 0, 0)
		}
		if s.text != stmt {
			b := append([]byte(name), 0)
			b = append(b, s.text...)
			b = append(b, 0)
			return 'P', append(b, params...)
		}
	case 'B':
		portal, rest, ok := cstring(body)
		if !ok {
			return typ, body
		}
		stmtName, binds, ok := cstring(rest)
		if !ok {
			return typ, body
		}
		r.mu.Lock()
		s, known := r.statements[stmtName]
		r.mu.Unlock()
		if !known {
			// 不是经代理 Parse 的语句（如 SQL 的 PREPARE 创建的）：审计时记下语句名
			s = pgStatement{text: fmt.Sprintf("-- prepared statement %q", stmtName)}
		}
		if s.v.Deferred {
			// 命中复核或告警规则的预备语句：每次绑定参数（每个 portal 只能执行一次）带参数单独复核或告警，
			// 审计记这次的结果，不沿用 Parse 时的
			var v Verdict
			if params, err := pgBindParams(binds, s.oids); err != nil {
				v = Verdict{Blocked: true, Action: s.action, Statement: s.text, Message: err.Error()}
			} else {
				prepared := s.v
				v = nativeWait(r.l, r.client, r.cr, nil, func(ctx context.Context, waiting func(string, string)) Verdict {
					return r.l.CheckExecute(ctx, prepared, params, waiting)
				})
			}
			s = pgStatement{text: v.Statement, action: v.Action, blocked: v.Blocked, review: v.Review, msg: v.Message}
		}
		if s.blocked {
			// 让 Bind 本身失败（错误信息里带着原因），服务端跳过本批其余消息直到 Sync；审计在 Bind 的错误响应到达时写入
			s.bindFailed = true
			r.push(&pgPending{extended: true, stmt: s.text, action: s.action, blocked: true, review: s.review, msg: s.msg, start: time.Now(), rows: -1})
		}
		r.mu.Lock()
		if len(r.portals) < maxPrepared || portal == "" {
			r.portals[portal] = s
		}
		r.mu.Unlock()
		if s.bindFailed {
			return 'B', pgFailingBind(portal, i18n.Msg(cmp.Or(s.msg, BlockedMessage)))
		}
	case 'E':
		portal, _, _ := cstring(body)
		r.mu.Lock()
		s, ok := r.portals[portal]
		r.mu.Unlock()
		if !ok {
			s.text = "-- portal " + portal
		}
		if s.bindFailed {
			break // Bind 已失败，服务端会跳过这个 Execute
		}
		r.push(&pgPending{extended: true, stmt: s.text, action: s.action, blocked: s.blocked, review: s.review, msg: s.msg, start: time.Now(), rows: -1})
	case 'C':
		if len(body) >= 2 {
			name, _, _ := cstring(body[1:])
			r.mu.Lock()
			if body[0] == 'S' {
				delete(r.statements, name)
			} else {
				delete(r.portals, name)
			}
			r.mu.Unlock()
		}
	case 'F':
		// 函数调用可以绕过语句直接调用服务器函数（如 lo_import），代理不放行：改成报错的简单查询，响应格式与失败的函数调用一致
		msg := "数据库代理不支持函数调用协议"
		r.push(&pgPending{stmt: "-- function call", blocked: true, start: time.Now(), rows: -1})
		return 'Q', append([]byte(pgBlockedSQL(i18n.T(msg))), 0)
	}
	return typ, body
}

func (r *pgRelay) front() *pgPending {
	if len(r.pending) == 0 {
		return nil
	}
	return r.pending[0]
}

func (r *pgRelay) pop() *pgPending {
	p := r.pending[0]
	r.pending = r.pending[1:]
	return p
}

func (r *pgRelay) fromUpstream(ur *bufio.Reader, client io.Writer) string {
	cw := bufio.NewWriterSize(client, 64<<10)
	for {
		typ, n, err := readPgHeader(ur)
		if err != nil {
			return "数据库连接已断开"
		}
		var h [5]byte
		h[0] = typ
		binary.BigEndian.PutUint32(h[1:], uint32(n+4))
		if _, err := cw.Write(h[:]); err != nil {
			return "客户端断开"
		}
		switch typ {
		case 'C', 'E', 'Z', 'I', 's':
			if n > 1<<20 {
				return "数据库响应格式错误"
			}
			body := make([]byte, n)
			if _, err := io.ReadFull(ur, body); err != nil {
				return "数据库连接已断开"
			}
			if _, err := cw.Write(body); err != nil {
				return "客户端断开"
			}
			r.observe(typ, body)
		default:
			if typ == 'D' {
				r.mu.Lock()
				if p := r.front(); p != nil {
					p.dataRows++
				}
				r.mu.Unlock()
			}
			if _, err := io.CopyN(cw, ur, int64(n)); err != nil {
				return "数据库连接已断开"
			}
		}
		if ur.Buffered() == 0 {
			if err := cw.Flush(); err != nil {
				return "客户端断开"
			}
		}
	}
}

func (r *pgRelay) observe(typ byte, body []byte) {
	var done []*pgPending
	r.mu.Lock()
	p := r.front()
	switch typ {
	case 'C':
		if p != nil {
			if n := commandTagRows(string(body)); n >= 0 {
				p.rows = max(p.rows, 0) + n
			} else if p.rows < 0 {
				p.rows = -1
			}
			if p.extended {
				done = append(done, r.pop())
			}
		}
	case 'E':
		if p != nil {
			if p.err == "" {
				p.err = pgErrorMessage(body)
			}
			if p.extended {
				done = append(done, r.pop())
			}
		}
	case 'I', 's':
		if p != nil && p.extended {
			done = append(done, r.pop())
		}
	case 'Z':
		// 一批请求结束：简单查询在这里结束；同批中还没有响应的 Execute 因前面出错而被跳过
		if p != nil && !p.extended {
			done = append(done, r.pop())
			break
		}
		for len(r.pending) > 0 && r.pending[0].extended {
			q := r.pop()
			if q.err == "" && q.rows < 0 && q.dataRows == 0 {
				q.err = "未执行（同一批次中前面的语句出错）"
			}
			done = append(done, q)
		}
	}
	r.mu.Unlock()
	for _, q := range done {
		r.record(q)
	}
}

// readBody 读 n 字节的消息体；大消息按实际到达的数据逐步分配内存
func readBody(r io.Reader, n int) ([]byte, error) {
	if n <= 64<<10 {
		b := make([]byte, n)
		_, err := io.ReadFull(r, b)
		return b, err
	}
	var buf bytes.Buffer
	buf.Grow(64 << 10)
	_, err := io.CopyN(&buf, r, int64(n))
	return buf.Bytes(), err
}

// pgFailingBind 必然失败的 Bind：绑定到一个不存在的语句，语句名就是给用户看的原因（带随机后缀，不会与已有的语句同名）
func pgFailingBind(portal, msg string) []byte {
	var tag [4]byte
	_, _ = rand.Read(tag[:])
	name := strings.ToValidUTF8(strings.ReplaceAll(msg, "\x00", ""), "?") + " [rstb-" + hex.EncodeToString(tag[:]) + "]"
	b := append([]byte(portal), 0)
	b = append(b, name...)
	return append(b, 0, 0, 0, 0, 0, 0, 0) // 参数格式、参数、结果格式个数都为 0
}

var errPgSQLExecute = errors.New("需要逐次复核的预备语句不能用 SQL 的 EXECUTE 执行，已拦截")

var pgExecuteWord = regexp.MustCompile(`(?i)\bEXECUTE\b`)

// executesDeferred 语句是否可能用 SQL 的 EXECUTE 执行需要逐次复核的协议层预备语句
// （PostgreSQL 中两者共用名字空间，EXECUTE 会绕过每次执行的复核）。宁可多拦：含 EXECUTE 且含任一这样的语句名即拦截
func (r *pgRelay) executesDeferred(stmt string) bool {
	if !pgExecuteWord.MatchString(stmt) {
		return false
	}
	lower := strings.ToLower(stmt)
	r.mu.Lock()
	defer r.mu.Unlock()
	for name, s := range r.statements {
		if name != "" && s.v.Deferred && strings.Contains(lower, strings.ToLower(name)) {
			return true
		}
	}
	return false
}
