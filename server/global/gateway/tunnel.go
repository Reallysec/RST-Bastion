// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package gateway

import (
	"context"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// acceptRetryDelay 接受连接暂时失败（如文件描述符用尽）后的重试间隔，避免空转
const acceptRetryDelay = 100 * time.Millisecond

// Tunnel 把本机一个端口上的连接经网关转发到固定的目标地址
type Tunnel struct {
	client   *ssh.Client
	target   string
	allowed  map[string]struct{}
	listener net.Listener

	// ctx 在隧道关闭时取消：中止进行中的拨号，并关闭各连接的目标端
	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	closed  bool
	inbound map[net.Conn]struct{}
}

// openTunnel 开始监听并在后台接受连接，返回隧道与对外的主机名、端口
func openTunnel(client *ssh.Client, ip string, port int, allowed map[string]struct{}) (*Tunnel, string, int, error) {
	// guacd 在另一个容器里，监听回环地址时它连不上
	host, err := os.Hostname()
	if err != nil {
		return nil, "", 0, err
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		return nil, "", 0, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &Tunnel{
		client: client,
		// JoinHostPort 会给 IPv6 地址加方括号，已经带方括号的先去掉
		target:   net.JoinHostPort(strings.Trim(ip, "[]"), strconv.Itoa(port)),
		allowed:  allowed,
		listener: listener,
		ctx:      ctx,
		cancel:   cancel,
		inbound:  map[net.Conn]struct{}{},
	}
	go r.serve()
	return r, host, listener.Addr().(*net.TCPAddr).Port, nil
}

func (r *Tunnel) serve() {
	for {
		conn, err := r.listener.Accept()
		if err != nil {
			select {
			case <-r.ctx.Done():
				return
			case <-time.After(acceptRetryDelay):
				continue
			}
		}
		if !r.permitted(conn) {
			_ = conn.Close()
			continue
		}
		go r.forward(conn)
	}
}

// forward 处理一个进来的连接，返回时两侧都已关闭
func (r *Tunnel) forward(in net.Conn) {
	defer func() { _ = in.Close() }()
	if !r.track(in) {
		return
	}
	defer r.untrack(in)

	// 隧道关闭后才拨通的连接由 DialContext 负责关闭
	out, err := r.client.DialContext(r.ctx, "tcp", r.target)
	if err != nil {
		return
	}
	defer func() { _ = out.Close() }()
	// 目标端是网关连接上的通道，网关失去响应时关闭它可能阻塞，所以不在 Close 里同步关闭。
	// 拨通与隧道关闭同时发生时 ctx 已取消，AfterFunc 会立即执行
	stop := context.AfterFunc(r.ctx, func() { _ = out.Close() })
	defer stop()

	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		done <- struct{}{}
	}
	go pipe(out, in)
	go pipe(in, out)
	<-done
	_ = in.Close()
	_ = out.Close()
	<-done
}

// track 登记连接，隧道已关闭时返回 false
func (r *Tunnel) track(conn net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.inbound[conn] = struct{}{}
	return true
}

func (r *Tunnel) untrack(conn net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.inbound, conn)
}

// Close 停止监听并断开所有连接，可重复调用
func (r *Tunnel) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	conns := r.inbound
	r.inbound = nil // 对 nil map 执行 delete 是安全的，untrack 不需要另外判断
	r.mu.Unlock()

	r.cancel()
	_ = r.listener.Close()
	// 同步关闭客户端一侧：Close 返回后客户端就不能再经隧道收发数据
	for conn := range conns {
		_ = conn.Close()
	}
}
