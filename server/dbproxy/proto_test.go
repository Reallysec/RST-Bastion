// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"bufio"
	"bytes"
	"database/sql"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
)

// fakeMySQLServer 用代理的握手与认证代码扮演服务器，接受一个连接：认证通过后对 COM_PING 回复 OK
func fakeMySQLServer(t *testing.T, password string) (addr string, result chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	result = make(chan string, 1)
	go func() {
		defer ln.Close()
		conn, err := ln.Accept()
		if err != nil {
			result <- err.Error()
			return
		}
		defer conn.Close()
		nonce := newScramble()
		_ = writeFrame(conn, 0, buildHandshake(7, nonce, proxyCaps))
		seq, p, err := readPacket(conn, 1<<16)
		if err != nil {
			result <- err.Error()
			return
		}
		resp, err := parseHandshakeResponse(p)
		if err != nil {
			result <- err.Error()
			return
		}
		if !verifyScramble(resp.plugin, nonce, resp.auth, password) {
			_, _ = writePacket(conn, seq+1, errPacket(1045, "28000", "Access denied"))
			result <- "denied user=" + resp.user
			return
		}
		next := seq + 1
		if resp.plugin == pluginCachingSha2 {
			next, _ = writePacket(conn, next, []byte{0x01, 0x03})
		}
		_, _ = writePacket(conn, next, okPayload(serverStatusAutocommit))
		result <- "ok user=" + resp.user + " db=" + resp.database + " plugin=" + resp.plugin
		for {
			_, cmd, err := readPacket(conn, 1<<20)
			if err != nil || len(cmd) == 0 || cmd[0] == comQuit {
				return
			}
			_, _ = writePacket(conn, 1, okPayload(serverStatusAutocommit))
		}
	}()
	return ln.Addr().String(), result
}

func TestMySQLClientHandshake(t *testing.T) {
	for _, tc := range []struct {
		name, password string
		ok             bool
	}{
		{"correct token", "s3cret-Token", true},
		{"wrong token", "wrong", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, result := fakeMySQLServer(t, "s3cret-Token")
			cfg := mysql.NewConfig()
			cfg.Net, cfg.Addr, cfg.User, cfg.Passwd, cfg.DBName = "tcp", addr, "rst_abc", tc.password, "shop"
			cfg.Timeout = 5 * time.Second
			connector, err := mysql.NewConnector(cfg)
			if err != nil {
				t.Fatal(err)
			}
			db := sql.OpenDB(connector)
			defer db.Close()
			err = db.PingContext(tctx)
			got := <-result
			if tc.ok {
				if err != nil {
					t.Fatalf("ping: %v (%s)", err, got)
				}
				if got != "ok user=rst_abc db=shop plugin=caching_sha2_password" {
					t.Fatalf("server saw %q", got)
				}
			} else if err == nil || !strings.Contains(got, "denied") {
				t.Fatalf("wrong password must be rejected: err=%v server=%q", err, got)
			}
		})
	}
}

func TestScrambleNative(t *testing.T) {
	nonce := []byte("01234567890123456789")
	if !verifyScramble(pluginNative, nonce, scrambleNative(nonce, "pw"), "pw") {
		t.Fatal("native round trip")
	}
	if verifyScramble(pluginNative, nonce, nil, "pw") || verifyScramble(pluginNative, nonce, scrambleNative(nonce, "x"), "pw") {
		t.Fatal("native must reject wrong data")
	}
	if verifyScramble("mysql_old_password", nonce, scrambleNative(nonce, "pw"), "pw") {
		t.Fatal("unknown plugin")
	}
}

// TestPostgresScram 用 pgconn（独立实现的 SCRAM 客户端，会校验服务端签名）连接代理的 SCRAM 服务端
func TestPostgresScram(t *testing.T) {
	for _, tc := range []struct {
		name, password string
		ok             bool
	}{
		{"correct token", "Tok3n-Secret", true},
		{"wrong token", "nope", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			params := make(chan map[string]string, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				for {
					code, body, err := readStartup(conn)
					if err != nil {
						return
					}
					if code == pgSSLRequest || code == pgGSSENCRequest {
						_, _ = conn.Write([]byte{'N'})
						continue
					}
					params <- parseStartupParams(body)
					break
				}
				ok, err := scramServer(conn, "Tok3n-Secret")
				if err != nil || !ok {
					_ = writePgMessage(conn, 'E', pgErrorBody("FATAL", "28P01", "password authentication failed"))
					return
				}
				_ = writePgMessage(conn, 'R', pgInt32(0))
				_ = writePgMessage(conn, 'S', []byte("server_version\x0016.0\x00"))
				_ = writePgMessage(conn, 'K', []byte{0, 0, 0, 1, 0, 0, 0, 2})
				_ = writePgMessage(conn, 'Z', []byte{'I'})
				_, _, _ = readPgMessage(conn, 1<<20) // Terminate
			}()
			host, port, _ := net.SplitHostPort(ln.Addr().String())
			connStr := "host=" + host + " port=" + port + " user=rst_x password=" + tc.password + " dbname=app sslmode=disable connect_timeout=5"
			conn, err := pgconn.Connect(tctx, connStr)
			p := <-params
			if p["user"] != "rst_x" || p["database"] != "app" {
				t.Fatalf("startup params %v", p)
			}
			if tc.ok {
				if err != nil {
					t.Fatalf("connect: %v", err)
				}
				if v := conn.ParameterStatus("server_version"); v != "16.0" {
					t.Fatalf("server_version = %q", v)
				}
				_ = conn.Close(tctx)
			} else if err == nil {
				_ = conn.Close(tctx)
				t.Fatal("wrong password must be rejected")
			}
		})
	}
}

func TestPgErrorMessage(t *testing.T) {
	if e := pgErrorMessage(pgErrorBody("ERROR", "42501", "nope")); e != "ERROR: nope (SQLSTATE 42501)" {
		t.Fatal(e)
	}
}

func TestRedisRESP(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$5\r\nhe lo\r\nPING\r\n"))
	args, err := readRedisCommand(r, redisAuthed)
	if err != nil || len(args) != 3 || string(args[2]) != "he lo" {
		t.Fatalf("array command: %q %v", args, err)
	}
	if s := redisStatement(args); s != `SET k "he lo"` {
		t.Fatalf("statement %q", s)
	}
	args, err = readRedisCommand(r, redisAuthed)
	if err != nil || len(args) != 1 || string(args[0]) != "PING" {
		t.Fatalf("inline command: %q %v", args, err)
	}
	if !bytes.Equal(encodeRedisCommand([][]byte{[]byte("GET"), []byte("k")}), []byte("*2\r\n$3\r\nGET\r\n$1\r\nk\r\n")) {
		t.Fatal("encode")
	}

	reply := "*3\r\n$5\r\nhello\r\n:42\r\n*1\r\n$-1\r\n-ERR next\r\n"
	src := bufio.NewReader(strings.NewReader(reply))
	var out bytes.Buffer
	rep, err := forwardRedisReply(src, &out, 0)
	if err != nil || rep.kind != '*' || rep.count != 3 {
		t.Fatalf("array reply %+v %v", rep, err)
	}
	rep, err = forwardRedisReply(src, &out, 0)
	if err != nil || rep.err != "ERR next" {
		t.Fatalf("error reply %+v %v", rep, err)
	}
	if out.String() != reply {
		t.Fatalf("forwarded bytes differ: %q", out.String())
	}
	if _, err := readRedisCommand(bufio.NewReader(strings.NewReader("*2\r\n$999999999999\r\n")), redisAuthed); err == nil {
		t.Fatal("oversized bulk must fail")
	}
	// 认证前：参数个数与长度都很小，超出时在分配内存之前就拒绝
	for name, in := range map[string]string{
		"too many args": "*7\r\n",
		"long arg":      "*2\r\n$4097\r\n",
		"long inline":   "AUTH " + strings.Repeat("x", 9000) + "\r\n",
		"inline args":   "a b c d e f g\r\n",
	} {
		if _, err := readRedisCommand(bufio.NewReader(strings.NewReader(in)), redisPreAuth); err == nil {
			t.Errorf("pre-auth %s must fail", name)
		}
	}
	if args, err := readRedisCommand(bufio.NewReader(strings.NewReader("*3\r\n$4\r\nAUTH\r\n$3\r\nrst\r\n$2\r\npw\r\n")), redisPreAuth); err != nil || len(args) != 3 {
		t.Errorf("pre-auth AUTH: %q %v", args, err)
	}
}

func TestMySQLFrameLimit(t *testing.T) {
	// 包头声明 16MB，限制 8KB：不读取内容直接失败
	if _, _, err := readFrame(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0}), mysqlHandshakeLimit); err == nil {
		t.Fatal("oversized frame must fail before reading")
	}
	big := append([]byte{0x00, 0x00, 0x02, 3}, bytes.Repeat([]byte{'a'}, 128<<10)...)
	if _, p, err := readFrame(bytes.NewReader(big), maxFrame); err != nil || len(p) != 128<<10 {
		t.Fatalf("large frame: %d %v", len(p), err)
	}
	// 声明的长度大于实际数据：返回错误而不是按声明分配
	if _, _, err := readFrame(bytes.NewReader([]byte{0xff, 0xff, 0xef, 0, 'x'}), maxFrame); err == nil {
		t.Fatal("truncated frame must fail")
	}
}

func TestPgBlockedSQL(t *testing.T) {
	a, b := pgBlockedSQL(`x'; DROP TABLE t; --\ $rst_`), pgBlockedSQL("y")
	if a[:8] == b[:8] && strings.Split(a, "BEGIN")[0] == strings.Split(b, "BEGIN")[0] {
		t.Error("dollar tag must be random")
	}
	tag := strings.TrimPrefix(strings.Split(a, "BEGIN")[0], "DO ")
	if !strings.HasSuffix(a, "END"+tag) || strings.Count(a, tag) != 2 {
		t.Fatalf("tag must appear exactly twice: %s", a)
	}
	if !strings.Contains(a, `MESSAGE = E'x\'; DROP TABLE t; --\\ $rst_'`) {
		t.Fatalf("message must be an escaped E'' literal: %s", a)
	}
}

func TestFormatRedisReply(t *testing.T) {
	got := formatRedisReply([]any{"a", int64(2), nil, []any{"x"}}, "")
	want := "1) \"a\"\n2) (integer) 2\n3) (nil)\n4) 1) \"x\""
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
