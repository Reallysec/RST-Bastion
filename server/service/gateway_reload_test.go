// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"net"
	"testing"
	"time"

	"next-terminal/server/global/gateway"
	"next-terminal/server/model"
)

// 旧网关正在拨号时重载：登记表里不能出现空档，否则这期间的连接会另外登记一个网关，随后被重载关掉
func TestReLoadLeavesNoGapWhileOldGatewayIsDialing(t *testing.T) {
	// 接受连接但从不应答的“网关”，让 SSH 握手一直等待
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

	const id = "reload-gap"
	m := &model.AccessGateway{ID: id, IP: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, Username: "u", Password: "p"}
	old := gateway.GlobalGatewayManager.Add(m)
	defer gateway.GlobalGatewayManager.Del(id)
	dialed := make(chan struct{})
	go func() {
		defer close(dialed)
		_, _, _ = old.OpenSshTunnel("s1", "127.0.0.1", 1)
	}()
	var conn net.Conn
	select {
	case conn = <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("旧网关没有开始拨号")
	}

	reloaded := make(chan *gateway.Gateway, 1)
	go func() { reloaded <- GatewayService.ReLoad(m) }()
	swapped := false
	for end := time.Now().Add(time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		g := gateway.GlobalGatewayManager.GetById(id)
		if g == nil {
			t.Error("重载期间查不到网关")
			break
		}
		if g != old {
			swapped = true
			break
		}
	}
	if !swapped {
		t.Error("旧网关拨号期间没有换上新网关")
	}
	_ = conn.Close() // 结束旧网关的拨号
	<-dialed
	if g := <-reloaded; gateway.GlobalGatewayManager.GetById(id) != g {
		t.Error("登记的不是重载后的网关")
	}
}
