// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"next-terminal/server/api"
	"next-terminal/server/common/nt"
	"next-terminal/server/i18n"
)

const redisMaxReplyLine = 64 << 10

// redisLimits 读取一条客户端命令的上限：参数个数、单个参数、全部参数的字节数、一行（内联命令或长度行）
type redisLimits struct {
	args, bulk, total, line int
}

var (
	// redisPreAuth 认证前只接受 AUTH / HELLO / QUIT，参数少而短
	redisPreAuth = redisLimits{args: 6, bulk: 4 << 10, total: 6 * 4 << 10, line: 8 << 10}
	redisAuthed  = redisLimits{args: 1 << 20, bulk: 512 << 20, total: 64 << 20, line: 64 << 10}
)

// redisDeniedNative 原生代理不转发的命令：订阅、监控、复制会让连接不再是“一条命令一个回复”；RESET 会把连接切回 default 用户
var redisDeniedNative = map[string]bool{
	"SUBSCRIBE": true, "PSUBSCRIBE": true, "SSUBSCRIBE": true, "UNSUBSCRIBE": true, "PUNSUBSCRIBE": true, "SUNSUBSCRIBE": true,
	"MONITOR": true, "SYNC": true, "PSYNC": true, "REPLCONF": true, "RESET": true,
}

// readRedisCommand 读一条命令：RESP 数组或内联命令。长度先与上限比较再读取，大参数按实际到达的数据逐步分配内存
func readRedisCommand(r *bufio.Reader, lim redisLimits) ([][]byte, error) {
	line, err := readRedisLine(r, lim.line)
	if err != nil {
		return nil, err
	}
	if len(line) == 0 {
		return nil, nil
	}
	if line[0] != '*' {
		args, err := SplitRedisArgs(string(line))
		if err != nil {
			return nil, err
		}
		if len(args) > lim.args {
			return nil, errors.New("Protocol error: too many arguments")
		}
		out := make([][]byte, len(args))
		for i, a := range args {
			out[i] = []byte(a)
		}
		return out, nil
	}
	n, err := strconv.Atoi(string(line[1:]))
	if err != nil || n > lim.args {
		return nil, errors.New("Protocol error: invalid multibulk length")
	}
	if n <= 0 {
		return nil, nil
	}
	args := make([][]byte, 0, min(n, 1024))
	total := 0
	for i := 0; i < n; i++ {
		h, err := readRedisLine(r, lim.line)
		if err != nil {
			return nil, err
		}
		if len(h) == 0 || h[0] != '$' {
			return nil, errors.New("Protocol error: expected '$'")
		}
		size, err := strconv.Atoi(string(h[1:]))
		if err != nil || size < 0 || size > lim.bulk {
			return nil, errors.New("Protocol error: invalid bulk length")
		}
		total += size
		if total > lim.total {
			return nil, errors.New("Protocol error: command too large")
		}
		var buf []byte
		if size <= 64<<10 {
			buf = make([]byte, size+2)
			if _, err := io.ReadFull(r, buf); err != nil {
				return nil, err
			}
		} else {
			var b bytes.Buffer
			b.Grow(64 << 10)
			if _, err := io.CopyN(&b, r, int64(size)+2); err != nil {
				return nil, err
			}
			buf = b.Bytes()
		}
		args = append(args, buf[:size])
	}
	return args, nil
}

// readRedisLine 读一行（去掉结尾的 \r\n）
func readRedisLine(r *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		line = append(line, chunk...)
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
		if len(line) > limit {
			return nil, errors.New("Protocol error: too big inline request")
		}
	}
	if len(line) > limit {
		return nil, errors.New("Protocol error: too big inline request")
	}
	return bytes.TrimRight(line, "\r\n"), nil
}

func encodeRedisCommand(args [][]byte) []byte {
	b := []byte("*" + strconv.Itoa(len(args)) + "\r\n")
	for _, a := range args {
		b = append(b, '$')
		b = strconv.AppendInt(b, int64(len(a)), 10)
		b = append(b, '\r', '\n')
		b = append(b, a...)
		b = append(b, '\r', '\n')
	}
	return b
}

type redisReply struct {
	kind  byte // + - : $ *
	err   string
	count int64
}

// forwardRedisReply 从上游读一个完整回复并原样写给客户端（大字符串直接复制，不整体缓存）
func forwardRedisReply(r *bufio.Reader, w io.Writer, depth int) (redisReply, error) {
	line, err := readRedisLine(r, redisMaxReplyLine)
	if err != nil {
		return redisReply{}, err
	}
	if len(line) == 0 {
		return redisReply{}, errors.New("回复格式错误")
	}
	if _, err := w.Write(append(line, '\r', '\n')); err != nil {
		return redisReply{}, err
	}
	rep := redisReply{kind: line[0], count: -1}
	switch line[0] {
	case '+':
	case '-':
		rep.err = string(line[1:])
	case ':':
		rep.count, _ = strconv.ParseInt(string(line[1:]), 10, 64)
	case '$':
		n, err := strconv.Atoi(string(line[1:]))
		if err != nil {
			return rep, errors.New("回复格式错误")
		}
		if n >= 0 {
			if _, err := io.CopyN(w, r, int64(n)+2); err != nil {
				return rep, err
			}
		}
	case '*':
		n, err := strconv.Atoi(string(line[1:]))
		if err != nil || depth > 64 {
			return rep, errors.New("回复格式错误")
		}
		rep.count = int64(n)
		for i := 0; i < n; i++ {
			if _, err := forwardRedisReply(r, w, depth+1); err != nil {
				return rep, err
			}
		}
	default:
		return rep, fmt.Errorf("不支持的回复类型 %q", line[0])
	}
	return rep, nil
}

// redisStatement 审计与过滤用的命令文本：参数以空格连接，含空白或引号的参数加引号
func redisStatement(args [][]byte) string {
	parts := make([]string, len(args))
	for i, a := range args {
		s := string(a)
		if s == "" || strings.ContainsAny(s, " \t\r\n\"'") {
			s = strconv.Quote(s)
		}
		parts[i] = s
	}
	return strings.Join(parts, " ")
}

// peekConn 嗅探首字节后仍能完整读取的连接
type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (c peekConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// serveRedis 处理一个 Redis 客户端连接：AUTH <令牌用户名> <令牌密码>（或 HELLO 2 AUTH …）认证后，
// 用资产账号连接上游，逐条命令检查、转发并审计。只支持 RESP2。
func serveRedis(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	clientIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	var client net.Conn = conn
	br := bufio.NewReaderSize(conn, 16<<10)
	if b, err := br.Peek(1); err == nil && b[0] == 0x16 && proxyTLS != nil {
		// TLS ClientHello
		tc := tls.Server(peekConn{Conn: conn, r: br}, proxyTLS)
		if err := tc.Handshake(); err != nil {
			return
		}
		client = tc
		br = bufio.NewReaderSize(tc, 16<<10)
	}
	cw := bufio.NewWriterSize(client, 64<<10)
	reply := func(s string) bool {
		_, err := cw.WriteString(s + "\r\n")
		return err == nil && cw.Flush() == nil
	}
	if requireTLS && client == conn {
		reply("-ERR " + i18n.T(errNeedTLS.Error()))
		return
	}

	var (
		tok   Token
		hello [][]byte // 认证用的 HELLO：连上上游后转发（去掉 AUTH）并把回复交给客户端
	)
	for {
		args, err := readRedisCommand(br, redisPreAuth)
		if err != nil {
			reply("-ERR " + err.Error())
			return
		}
		if len(args) == 0 {
			continue
		}
		var user, pass string
		switch strings.ToUpper(string(args[0])) {
		case "AUTH":
			if len(args) != 3 {
				reply("-ERR " + i18n.T("请使用 AUTH <令牌用户名> <令牌密码>"))
				continue
			}
			user, pass = string(args[1]), string(args[2])
		case "HELLO":
			if len(args) >= 2 && string(args[1]) != "2" {
				reply("-NOPROTO unsupported protocol version")
				continue
			}
			hello = [][]byte{[]byte("HELLO")}
			if len(args) >= 2 {
				hello = append(hello, args[1])
			}
			for i := 2; i < len(args); i++ {
				switch strings.ToUpper(string(args[i])) {
				case "AUTH":
					if i+2 < len(args) {
						user, pass = string(args[i+1]), string(args[i+2])
						i += 2
					}
				case "SETNAME":
					if i+1 < len(args) {
						hello = append(hello, []byte("SETNAME"), args[i+1])
						i++
					}
				}
			}
			if user == "" {
				hello = nil
				reply("-NOAUTH HELLO must be called with AUTH <user> <password> on this proxy")
				continue
			}
			if len(hello) == 1 {
				hello = append(hello, []byte("2"))
			}
		case "QUIT":
			reply("+OK")
			return
		default:
			reply("-NOAUTH Authentication required.")
			continue
		}
		t, ok := tokens.Begin(user, nt.Redis)
		if ok {
			ok = subtle.ConstantTimeCompare([]byte(t.Secret), []byte(pass)) == 1
			tokens.Finish(t.ID, ok)
		}
		if !ok {
			hello = nil
			reply("-WRONGPASS invalid username-password pair or user is disabled.")
			continue
		}
		tok = t
		break
	}

	l, err := openNative(tok, clientIP, "")
	if err != nil {
		reply("-ERR " + strings.ReplaceAll(i18n.Msg(err.Error()), "\n", " "))
		return
	}
	up, ur, err := dialRedis(l.Target)
	if err != nil {
		reply("-ERR " + i18n.T(failNative(l, err).Error()))
		return
	}
	closer := closeOnce(client.Close, up.Close)
	if err := l.register(nil, closer); err != nil {
		closer()
		failNative(l, err)
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if hello != nil {
		if _, err := up.Write(encodeRedisCommand(hello)); err != nil {
			l.End(api.TunnelClosed, "数据库连接已断开")
			return
		}
		if _, err := forwardRedisReply(ur, cw, 0); err != nil || cw.Flush() != nil {
			l.End(api.TunnelClosed, "数据库连接已断开")
			return
		}
	} else if !reply("+OK") {
		l.End(api.TunnelClosed, "客户端已断开")
		return
	}
	reason := relayRedis(l, client, br, cw, up, ur)
	l.End(api.Normal, reason)
}

// dialRedis 以资产账号连接上游 Redis（AUTH、SELECT 默认库）
func dialRedis(t *Target) (net.Conn, *bufio.Reader, error) {
	raw, err := net.DialTimeout("tcp", t.Addr(), 10*time.Second)
	if err != nil {
		return nil, nil, err
	}
	var conn net.Conn = raw
	fail := func(err error) (net.Conn, *bufio.Reader, error) {
		_ = raw.Close()
		return nil, nil, err
	}
	_ = raw.SetDeadline(time.Now().Add(20 * time.Second))
	if cfg := t.TLSConfig(); cfg != nil {
		tc := tls.Client(raw, cfg)
		if err := tc.Handshake(); err != nil {
			return fail(err)
		}
		conn = tc
	}
	br := bufio.NewReaderSize(conn, 64<<10)
	call := func(args ...string) error {
		b := make([][]byte, len(args))
		for i, a := range args {
			b[i] = []byte(a)
		}
		if _, err := conn.Write(encodeRedisCommand(b)); err != nil {
			return err
		}
		line, err := readRedisLine(br, redisMaxReplyLine)
		if err != nil {
			return err
		}
		if len(line) > 0 && line[0] == '-' {
			return errors.New(string(line[1:]))
		}
		return nil
	}
	if t.Password != "" {
		args := []string{"AUTH", t.Password}
		if t.Username != "" {
			args = []string{"AUTH", t.Username, t.Password}
		}
		if err := call(args...); err != nil {
			return fail(err)
		}
	}
	if t.Database != "" && t.Database != "0" {
		if _, err := strconv.Atoi(t.Database); err != nil {
			return fail(errors.New("Redis 的默认数据库必须是库编号（0、1、2…）"))
		}
		if err := call("SELECT", t.Database); err != nil {
			return fail(err)
		}
	}
	_ = raw.SetDeadline(time.Time{})
	return conn, br, nil
}

func relayRedis(l *Live, client net.Conn, cr *bufio.Reader, cw *bufio.Writer, up net.Conn, ur *bufio.Reader) string {
	errReply := func(msg string) error {
		_, err := cw.WriteString("-ERR " + strings.ReplaceAll(msg, "\n", " ") + "\r\n")
		return err
	}
	// 事务中有命令被拦截（没有进入队列）时，与 Redis 对入队失败的处理一致：EXEC 时整个事务放弃（向上游发 DISCARD），
	// 返回 EXECABORT，不执行队列里其余的命令
	inMulti, dirty := false, false
	for {
		args, err := readRedisCommand(cr, redisAuthed)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return "客户端断开"
			}
			_ = errReply(err.Error())
			_ = cw.Flush()
			return "客户端协议错误"
		}
		if !l.Alive() {
			return "会话已关闭"
		}
		if len(args) == 0 {
			continue
		}
		name := strings.ToUpper(string(args[0]))
		stmt := redisStatement(args)
		var werr error
		denied := true
		switch {
		case name == "QUIT":
			_, _ = cw.WriteString("+OK\r\n")
			_ = cw.Flush()
			return "客户端断开"
		case name == "AUTH":
			werr = errReply(i18n.T("已通过堡垒机认证，不能切换账号"))
		case name == "HELLO" && len(args) >= 2 && string(args[1]) != "2":
			_, werr = cw.WriteString("-NOPROTO unsupported protocol version\r\n")
		case name == "HELLO" && bytes.Contains(bytes.ToUpper(bytes.Join(args, []byte{' '})), []byte(" AUTH ")):
			werr = errReply(i18n.T("已通过堡垒机认证，不能切换账号"))
		case redisDeniedNative[name] || redisDeniedArgs(toStrings(args)):
			werr = errReply(i18n.Tf("数据库代理不支持 %s 命令", name))
		case name == "EXEC" && dirty:
			inMulti, dirty = false, false
			if _, err := up.Write(encodeRedisCommand([][]byte{[]byte("DISCARD")})); err != nil {
				return "数据库连接已断开"
			}
			if _, err := forwardRedisReply(ur, io.Discard, 0); err != nil {
				return "数据库连接已断开"
			}
			l.Record(Exec{Statement: stmt, Blocked: true, Rows: -1, Error: errRedisExecAbort})
			_, werr = cw.WriteString("-EXECABORT " + i18n.T(errRedisExecAbort) + "\r\n")
			denied = false
		default:
			// 命中复核规则时在这里等待审批；开始等待前先把流水线里已有的回复发给客户端
			v := nativeCheck(l, client, cr, stmt, func() { _ = cw.Flush() })
			if v.Blocked {
				l.Record(Exec{Statement: stmt, Action: v.Action, Blocked: true, Rows: -1, Error: v.Message, Review: v.Review})
				werr = errReply(i18n.Msg(v.Message))
				break
			}
			start := time.Now()
			if _, err := up.Write(encodeRedisCommand(args)); err != nil {
				return "数据库连接已断开"
			}
			rep, err := forwardRedisReply(ur, cw, 0)
			if err != nil {
				return "数据库连接已断开"
			}
			if name == "SELECT" && rep.kind == '+' && len(args) == 2 {
				l.SetDatabase(string(args[1]))
			}
			switch name {
			case "MULTI":
				if rep.kind == '+' {
					inMulti, dirty = true, false
				}
			case "EXEC", "DISCARD":
				inMulti, dirty = false, false
			}
			denied = false
			l.Record(Exec{Statement: stmt, Action: v.Action, Review: v.Review, Rows: rep.count, Duration: time.Since(start), Error: rep.err})
		}
		if denied && inMulti {
			dirty = true
		}
		if werr != nil {
			return "客户端断开"
		}
		if cr.Buffered() == 0 {
			if err := cw.Flush(); err != nil {
				return "客户端断开"
			}
		}
	}
}

func toStrings(args [][]byte) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = string(a)
	}
	return out
}

const errRedisExecAbort = "事务中有命令被拦截，整个事务已放弃，未执行"
