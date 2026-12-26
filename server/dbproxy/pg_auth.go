// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/jackc/pgx/v5/pgconn"
)

// PostgreSQL 上游认证（与 MySQL 的规则一致，见 docs/DATABASE_ACCESS.md）：
//   - 明文密码（AuthenticationCleartextPassword）只在校验证书的 TLS 上发送；
//   - MD5 只在 TLS 上，或资产明确开启「允许 MD5」时使用（MD5 的应答可被截获后离线猜解）；
//   - 其他情况只接受 SCRAM-SHA-256，服务器要求别的方式时断开连接，密码不会发出。
//
// pgx 收到认证请求后立即用配置里的密码应答，ValidateConnect 在认证完成之后才运行，来不及阻止。
// 所以在 AfterNetConnect（TLS 之后、发送启动消息之前）包装连接，读到认证请求时先检查，不允许时返回错误，
// pgx 拿不到这条请求，也就不会发送密码。

// 认证请求的类型（AuthenticationXXX 消息里的 int32）
const (
	pgAuthOk           = 0
	pgAuthCleartext    = 3
	pgAuthMD5          = 5
	pgAuthSASL         = 10
	pgAuthSASLContinue = 11
	pgAuthSASLFinal    = 12
)

var (
	errPgCleartext = errors.New("数据库要求以明文发送密码，只有资产的 TLS 设为「加密并校验证书」时才允许；请改用 SCRAM-SHA-256 认证或校验证书")
	errPgMD5       = errors.New("数据库要求 MD5 密码认证，未加密的连接上不允许；请改用 SCRAM-SHA-256 认证、开启 TLS，或在资产的高级设置里允许 MD5")
	errPgAuthType  = errors.New("数据库要求的认证方式不受支持，请改用 SCRAM-SHA-256 认证")
)

// pgAuthPolicy 连接上游时允许的认证方式
type pgAuthPolicy struct {
	verified bool // TLS 且校验证书
	tls      bool // TLS（可能不校验证书）
	allowMD5 bool // 资产允许在未加密的连接上使用 MD5
}

func (t *Target) pgAuthPolicy() pgAuthPolicy {
	return pgAuthPolicy{verified: t.Verified(), tls: t.TLSConfig() != nil, allowMD5: t.AllowMD5}
}

func (p pgAuthPolicy) check(code uint32) error {
	switch code {
	case pgAuthOk, pgAuthSASL, pgAuthSASLContinue, pgAuthSASLFinal:
		return nil
	case pgAuthCleartext:
		if p.verified {
			return nil
		}
		return errPgCleartext
	case pgAuthMD5:
		if p.tls || p.allowMD5 {
			return nil
		}
		return errPgMD5
	}
	// Kerberos、GSS、SSPI 等：堡垒机不使用
	return fmt.Errorf("%w（类型 %d）", errPgAuthType, code)
}

// afterNetConnect 设置到 pgconn.Config.AfterNetConnect
func (p pgAuthPolicy) afterNetConnect(_ context.Context, _ *pgconn.Config, conn net.Conn) (net.Conn, error) {
	return &pgAuthConn{Conn: conn, policy: p}, nil
}

// pgAuthConn 认证完成之前逐条检查服务器发来的消息；收到 AuthenticationOk 或 ErrorResponse 之后直接转发
type pgAuthConn struct {
	net.Conn
	policy pgAuthPolicy
	buf    []byte // 已检查、尚未交给 pgx 的数据
	done   bool
	err    error
}

// pgAuthMaxMessage 认证阶段一条消息的长度上限
const pgAuthMaxMessage = 64 << 10

func (c *pgAuthConn) Read(p []byte) (int, error) {
	for len(c.buf) == 0 {
		if c.err != nil {
			return 0, c.err
		}
		if c.done {
			return c.Conn.Read(p)
		}
		c.err = c.next()
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

// next 读一条完整的消息，检查后放入 buf
func (c *pgAuthConn) next() error {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c.Conn, hdr); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint32(hdr[1:])) - 4
	if n < 0 || n > pgAuthMaxMessage {
		_ = c.Conn.Close()
		return errors.New("数据库在认证阶段发来的消息格式错误")
	}
	msg := make([]byte, 5+n)
	copy(msg, hdr)
	if _, err := io.ReadFull(c.Conn, msg[5:]); err != nil {
		return err
	}
	switch hdr[0] {
	case 'R':
		if n < 4 {
			_ = c.Conn.Close()
			return errors.New("数据库在认证阶段发来的消息格式错误")
		}
		code := binary.BigEndian.Uint32(msg[5:])
		if err := c.policy.check(code); err != nil {
			// 不把这条请求交给 pgx：它不会应答，密码不会发出
			_ = c.Conn.Close()
			return err
		}
		if code == pgAuthOk {
			c.done = true
		}
	case 'E':
		c.done = true
	}
	c.buf = msg
	return nil
}
