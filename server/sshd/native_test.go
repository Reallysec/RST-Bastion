// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package sshd

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"next-terminal/server/service"

	"github.com/gliderlabs/ssh"
)

// nativeFakeCtx 实现 ssh.Context，只用到取值、存值
type nativeFakeCtx struct {
	context.Context
	sync.Mutex
	user string
	vals map[any]any
}

func newNativeFakeCtx(user string) *nativeFakeCtx {
	return &nativeFakeCtx{Context: tctx, user: user, vals: map[any]any{}}
}

func (c *nativeFakeCtx) Value(k any) any {
	if v, ok := c.vals[k]; ok {
		return v
	}
	return c.Context.Value(k)
}
func (c *nativeFakeCtx) SetValue(k, v any)             { c.vals[k] = v }
func (c *nativeFakeCtx) User() string                  { return c.user }
func (c *nativeFakeCtx) SessionID() string             { return "s" }
func (c *nativeFakeCtx) ClientVersion() string         { return "" }
func (c *nativeFakeCtx) ServerVersion() string         { return "" }
func (c *nativeFakeCtx) RemoteAddr() net.Addr          { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *nativeFakeCtx) LocalAddr() net.Addr           { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *nativeFakeCtx) Permissions() *ssh.Permissions { return &ssh.Permissions{} }

type countCloser struct{ n int }

func (c *countCloser) Close() error { c.n++; return nil }

// 一条令牌连接只能打开一个会话通道；令牌不可用时拒绝并关闭整条连接
func TestNativeBeginOneSessionPerConnection(t *testing.T) {
	ctx := newNativeFakeCtx("rst_0123456789abcdef")
	conn := &countCloser{}
	ctx.SetValue(ssh.ContextKeyConn, conn)
	ctx.SetValue(ctxNativeToken, &nativeConn{tok: service.NativeToken{ID: "rst_0123456789abcdef"}})

	// 令牌不在存储里（已过期或作废）：打开会话被拒绝，done 关闭连接
	_, done, err := nativeBegin(ctx)
	if err == nil {
		t.Fatal("unknown token must be rejected at channel open")
	}
	done()
	if conn.n != 1 {
		t.Fatalf("connection closed %d times, want 1", conn.n)
	}
	// 同一连接上的第二个会话通道
	_, done, err = nativeBegin(ctx)
	done()
	if err == nil || !strings.Contains(err.Error(), "只能打开一个会话") {
		t.Fatalf("second channel: %v", err)
	}
	if conn.n != 1 {
		t.Fatal("rejecting an extra channel must not close the connection again")
	}
	// 没有经令牌认证的连接
	if _, _, err := nativeBegin(newNativeFakeCtx("alice")); err == nil {
		t.Fatal("plain connection accepted")
	}
}

// rst_ 格式的用户名不回落到平台用户认证，也不能用公钥
func TestNativeTokenNamesNeverFallBack(t *testing.T) {
	var s sshd
	for _, name := range []string{"rst_0123456789abcdef", "rst_0123456789abcdef@web"} {
		ok, handled := s.nativePasswordAuth(newNativeFakeCtx(name), "whatever")
		if ok || !handled {
			t.Errorf("%s: ok=%v handled=%v", name, ok, handled)
		}
		if !nativePublicKeyDenied(newNativeFakeCtx(name)) {
			t.Errorf("%s: public key not denied", name)
		}
	}
	if _, handled := s.nativePasswordAuth(newNativeFakeCtx("alice"), "x"); handled {
		t.Fatal("normal user handled as token")
	}
}

// 令牌连接启用后有空闲超时；未启用的连接不受影响
func TestNativeTimeoutConn(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	ctx := newNativeFakeCtx("x")
	wrapped := nativeWrapConn(ctx, a)
	tc := ctx.Value(ctxNativeConn).(*nativeTimeoutConn)
	if wrapped != tc || tc.active.Load() {
		t.Fatal("wrapper must be registered and inactive")
	}
	tc.activate(50*time.Millisecond, time.Hour)
	start := time.Now()
	_, err := wrapped.Read(make([]byte, 1))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read after idle: %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("idle timeout not applied")
	}
	// 最长时长早于空闲期限时以最长时长为准
	tc.activate(time.Hour, 0)
	if _, err := wrapped.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read after max lifetime: %v", err)
	}
}
