// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package gateway

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gliderlabs/ssh"

	"next-terminal/server/model"
)

// startSSHGateway 启动一个允许端口转发的 SSH 服务，返回端口与当前连接数
func startSSHGateway(t *testing.T) (int, *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conns := new(atomic.Int32)
	srv := &ssh.Server{
		Handler:                     func(s ssh.Session) {},
		PasswordHandler:             func(ctx ssh.Context, pass string) bool { return ctx.User() == "gw" && pass == "secret" },
		LocalPortForwardingCallback: func(ssh.Context, string, uint32) bool { return true },
		ChannelHandlers:             map[string]ssh.ChannelHandler{"direct-tcpip": ssh.DirectTCPIPHandler},
		ConnCallback: func(ctx ssh.Context, c net.Conn) net.Conn {
			conns.Add(1)
			go func() { <-ctx.Done(); conns.Add(-1) }()
			return c
		},
	}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return l.Addr().(*net.TCPAddr).Port, conns
}

// startEcho 启动按行回显的目标服务
func startEcho(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func addGateway(t *testing.T, port int, password string) *Gateway {
	t.Helper()
	id := t.Name()
	g := GlobalGatewayManager.Add(&model.AccessGateway{
		ID: id, GatewayType: "ssh", IP: "127.0.0.1", Port: port, Username: "gw", Password: password,
	})
	t.Cleanup(func() { GlobalGatewayManager.Del(id) })
	return g
}

func dialTunnel(t *testing.T, host string, port int) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		t.Fatalf("连接隧道入口失败：%v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return c
}

func roundTrip(c net.Conn, msg string) error {
	if _, err := fmt.Fprintln(c, msg); err != nil {
		return err
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return err
	}
	if strings.TrimSpace(line) != msg {
		return fmt.Errorf("回显不一致：%q", line)
	}
	return nil
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("未达到预期：" + what)
}

// 多个用户同时遇到未登记的网关时应共用一个
func TestManagerGetOrAddConcurrent(t *testing.T) {
	m := &model.AccessGateway{ID: "shared", IP: "10.0.0.1", Port: 22}
	t.Cleanup(func() { GlobalGatewayManager.Del(m.ID) })
	got := make([]*Gateway, 20)
	var wg sync.WaitGroup
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i] = GlobalGatewayManager.GetOrAdd(m)
		}()
	}
	wg.Wait()
	for _, g := range got {
		if g == nil || g != GlobalGatewayManager.GetById(m.ID) {
			t.Fatal("并发登记得到了不同的网关")
		}
	}
}

func TestManagerRegistry(t *testing.T) {
	if GlobalGatewayManager.GetById("missing") != nil {
		t.Fatal("不存在的网关应返回 nil")
	}
	GlobalGatewayManager.Del("missing") // 不应 panic
	m := &model.AccessGateway{ID: "reg", GatewayType: "rdp", IP: "10.0.0.1", Port: 443, Username: "u", Password: "p", PrivateKey: "k", Passphrase: "pp"}
	g := GlobalGatewayManager.Add(m)
	if GlobalGatewayManager.GetById("reg") != g {
		t.Fatal("取回的不是同一个网关")
	}
	if g.ID != "reg" || g.GatewayType != "rdp" || g.IP != "10.0.0.1" || g.Port != 443 || g.Username != "u" ||
		g.Password != "p" || g.PrivateKey != "k" || g.Passphrase != "pp" {
		t.Fatalf("网关参数不完整：%+v", g)
	}
	if on, msg := g.Status(); on || msg != "暂未使用" {
		t.Fatalf("初始状态：%v %q", on, msg)
	}
	GlobalGatewayManager.Del("reg")
	if GlobalGatewayManager.GetById("reg") != nil {
		t.Fatal("删除后仍能取到")
	}
}

func TestTunnelLifecycle(t *testing.T) {
	port, conns := startSSHGateway(t)
	echo := startEcho(t)
	g := addGateway(t, port, "secret")

	h1, p1, err := g.OpenSshTunnel("a", "127.0.0.1", echo)
	if err != nil {
		t.Fatal(err)
	}
	h2, p2, err := g.OpenSshTunnel("b", "127.0.0.1", echo)
	if err != nil {
		t.Fatal(err)
	}
	if on, msg := g.Status(); !on || msg != "使用中" {
		t.Fatalf("使用中状态：%v %q", on, msg)
	}
	if n := conns.Load(); n != 1 {
		t.Fatalf("多条隧道应共用一条网关连接，实际 %d", n)
	}
	// 一条隧道支持多个并发连接
	a1, a2, b := dialTunnel(t, h1, p1), dialTunnel(t, h1, p1), dialTunnel(t, h2, p2)
	for i, c := range []net.Conn{a1, a2, b} {
		if err := roundTrip(c, fmt.Sprintf("hello-%d", i)); err != nil {
			t.Fatal(err)
		}
	}

	g.CloseSshTunnel("a")
	for _, c := range []net.Conn{a1, a2} {
		if roundTrip(c, "x") == nil {
			t.Fatal("隧道关闭后，已有连接应断开")
		}
	}
	if c, err := net.DialTimeout("tcp", net.JoinHostPort(h1, strconv.Itoa(p1)), time.Second); err == nil {
		_ = c.Close()
		t.Fatal("隧道关闭后仍在监听")
	}
	if err := roundTrip(b, "still"); err != nil {
		t.Fatalf("关闭一条隧道影响了另一条：%v", err)
	}

	g.CloseSshTunnel("b")
	g.CloseSshTunnel("b") // 重复关闭无副作用
	if on, msg := g.Status(); on || msg != "暂未使用" {
		t.Fatalf("空闲状态：%v %q", on, msg)
	}
	eventually(t, "最后一条隧道关闭后断开网关连接", func() bool { return conns.Load() == 0 })

	// 断开后可以再次使用
	h, p, err := g.OpenSshTunnel("c", "127.0.0.1", echo)
	if err != nil {
		t.Fatal(err)
	}
	if err := roundTrip(dialTunnel(t, h, p), "again"); err != nil {
		t.Fatal(err)
	}
}

func TestTunnelSameIdReplacesOld(t *testing.T) {
	port, _ := startSSHGateway(t)
	echo := startEcho(t)
	g := addGateway(t, port, "secret")
	h1, p1, err := g.OpenSshTunnel("a", "127.0.0.1", echo)
	if err != nil {
		t.Fatal(err)
	}
	h2, p2, err := g.OpenSshTunnel("a", "127.0.0.1", echo)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := net.DialTimeout("tcp", net.JoinHostPort(h1, strconv.Itoa(p1)), time.Second); err == nil {
		_ = c.Close()
		t.Fatal("旧隧道仍在监听")
	}
	if err := roundTrip(dialTunnel(t, h2, p2), "new"); err != nil {
		t.Fatal(err)
	}
}

func TestTunnelTargetDownKeepsServing(t *testing.T) {
	port, _ := startSSHGateway(t)
	g := addGateway(t, port, "secret")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	h, p, err := g.OpenSshTunnel("a", "127.0.0.1", target)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // 目标拒绝连接时关闭该连接，隧道继续接受新连接
		if roundTrip(dialTunnel(t, h, p), "x") == nil {
			t.Fatal("目标不可达时不应有回显")
		}
	}
}

func TestTunnelClosesPeerWhenOneSideEnds(t *testing.T) {
	port, _ := startSSHGateway(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			accepted <- c
		}
	}()
	g := addGateway(t, port, "secret")
	h, p, err := g.OpenSshTunnel("a", "127.0.0.1", l.Addr().(*net.TCPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	c := dialTunnel(t, h, p)
	remote := <-accepted
	_ = remote.Close()
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("目标断开后客户端应读到 EOF，实际 %v", err)
	}
}

func TestDelClosesTunnels(t *testing.T) {
	port, conns := startSSHGateway(t)
	g := addGateway(t, port, "secret")
	h, p, err := g.OpenSshTunnel("a", "127.0.0.1", startEcho(t))
	if err != nil {
		t.Fatal(err)
	}
	GlobalGatewayManager.Del(g.ID)
	if c, err := net.DialTimeout("tcp", net.JoinHostPort(h, strconv.Itoa(p)), time.Second); err == nil {
		_ = c.Close()
		t.Fatal("删除网关后隧道仍在监听")
	}
	eventually(t, "删除网关后断开连接", func() bool { return conns.Load() == 0 })
}

func TestGatewayAuthFailure(t *testing.T) {
	port, _ := startSSHGateway(t)
	g := addGateway(t, port, "wrong")
	if _, _, err := g.OpenSshTunnel("a", "127.0.0.1", 1); err == nil || !strings.HasPrefix(err.Error(), "接入网关不可用：") {
		t.Fatalf("错误：%v", err)
	}
	if on, msg := g.Status(); on || !strings.HasPrefix(msg, "接入网关不可用：") {
		t.Fatalf("状态：%v %q", on, msg)
	}
}

func TestTunnelRejectsForeignClients(t *testing.T) {
	addr := func(s string) net.Conn { a, _ := net.ResolveTCPAddr("tcp", s); return addrConn{remote: a} }
	r := &Tunnel{allowed: map[string]struct{}{"10.0.0.5": {}}}
	for s, want := range map[string]bool{"10.0.0.5:1": true, "127.0.0.1:1": true, "[::1]:1": true, "10.0.0.6:1": false} {
		if got := r.permitted(addr(s)); got != want {
			t.Errorf("%s：%v", s, got)
		}
	}
}

type addrConn struct {
	net.Conn
	remote net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.remote }
