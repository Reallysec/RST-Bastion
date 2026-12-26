// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const fakePgPassword = "upstream-secret-9f3a"

// fakePgServer 只走到认证这一步的 PostgreSQL：读启动消息，发出指定类型的认证请求，
// 然后把客户端之后发来的全部字节交给 got（连接关闭或 1 秒后）
func fakePgServer(t *testing.T, authCode uint32, salt []byte) (port int, got chan []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got = make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		var n uint32
		if err := binary.Read(conn, binary.BigEndian, &n); err != nil || n < 8 || n > 10000 {
			got <- nil
			return
		}
		if _, err := io.ReadFull(conn, make([]byte, n-4)); err != nil {
			got <- nil
			return
		}
		body := binary.BigEndian.AppendUint32(nil, authCode)
		body = append(body, salt...)
		msg := append([]byte{'R'}, binary.BigEndian.AppendUint32(nil, uint32(4+len(body)))...)
		_, _ = conn.Write(append(msg, body...))
		rest, _ := io.ReadAll(conn)
		got <- rest
	}()
	return ln.Addr().(*net.TCPAddr).Port, got
}

func connectFake(t *testing.T, target *Target) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(tctx, 3*time.Second)
	defer cancel()
	cfg, err := pgConfig(target, "app")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err == nil {
		_ = conn.Close(ctx)
	}
	return err
}

func TestPgAuthPasswordNeverSentInsecurely(t *testing.T) {
	cases := []struct {
		name     string
		code     uint32
		salt     []byte
		allowMD5 bool
		want     error
	}{
		{"cleartext over plaintext", pgAuthCleartext, nil, false, errPgCleartext},
		{"md5 over plaintext", pgAuthMD5, []byte{1, 2, 3, 4}, false, errPgMD5},
		{"kerberos", 2, nil, false, errPgAuthType},
		// 资产明确允许 MD5：发送 MD5 应答（不是明文密码）
		{"md5 allowed", pgAuthMD5, []byte{1, 2, 3, 4}, true, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			port, got := fakePgServer(t, c.code, c.salt)
			target := &Target{Protocol: "postgresql", Host: "127.0.0.1", Port: port, Username: "app", Password: fakePgPassword, AllowMD5: c.allowMD5}
			err := connectFake(t, target)
			sent := <-got
			if bytes.Contains(sent, []byte(fakePgPassword)) {
				t.Fatalf("password left the bastion: %q", sent)
			}
			if c.want != nil {
				if !errors.Is(err, c.want) {
					t.Fatalf("err = %v, want %v", err, c.want)
				}
				if bytes.IndexByte(sent, 'p') == 0 {
					t.Fatalf("a password message was sent: %q", sent)
				}
				return
			}
			if len(sent) == 0 || sent[0] != 'p' {
				t.Fatalf("expected an MD5 password message, got %q (err %v)", sent, err)
			}
		})
	}
}

func TestPgAuthPolicy(t *testing.T) {
	plain := pgAuthPolicy{}
	unverified := pgAuthPolicy{tls: true}
	verified := pgAuthPolicy{tls: true, verified: true}
	for _, c := range []struct {
		p    pgAuthPolicy
		code uint32
		ok   bool
	}{
		{plain, pgAuthSASL, true},
		{plain, pgAuthOk, true},
		{plain, pgAuthCleartext, false},
		{unverified, pgAuthCleartext, false},
		{verified, pgAuthCleartext, true},
		{plain, pgAuthMD5, false},
		{unverified, pgAuthMD5, true},
		{pgAuthPolicy{allowMD5: true}, pgAuthMD5, true},
		{verified, 7, false},
	} {
		if err := c.p.check(c.code); (err == nil) != c.ok {
			t.Errorf("%+v code %s: err %v", c.p, strconv.Itoa(int(c.code)), err)
		}
	}
}

// 原生代理连接上游走的是 dialPostgres（pgconn），同样不能发出密码
func TestPgAuthNativeDial(t *testing.T) {
	port, got := fakePgServer(t, pgAuthCleartext, nil)
	_, err := dialPostgres(&Target{Protocol: "postgresql", Host: "127.0.0.1", Port: port, Username: "app", Password: fakePgPassword}, nil)
	if !errors.Is(err, errPgCleartext) {
		t.Fatalf("err = %v", err)
	}
	if sent := <-got; bytes.Contains(sent, []byte(fakePgPassword)) {
		t.Fatalf("password left the bastion: %q", sent)
	}
}
