// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package session

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"next-terminal/server/common/nt"

	"github.com/gorilla/websocket"
)

// wsPair 返回服务端连接（被测的观察者连接）和客户端连接
func wsPair(t *testing.T) (*websocket.Conn, *websocket.Conn) {
	t.Helper()
	conns := make(chan *websocket.Conn, 1)
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		conns <- c
	}))
	t.Cleanup(srv.Close)
	client, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return <-conns, client
}

// 不读数据的观察者不能卡住所有者的输出：队列满时断开这个观察者
func TestSlowObserverDoesNotBlockOutput(t *testing.T) {
	old := terminalQueue
	terminalQueue = 8
	defer func() { terminalQueue = old }()

	ws, _ := wsPair(t) // 客户端从不读取
	owner := &Session{ID: "s", Mode: nt.Native, Observer: NewObserver("s")}
	ob := &Session{ID: "ob", Mode: nt.Native, WebSocket: ws}
	owner.AttachObserver(ob, nil)

	chunk := []byte(strings.Repeat("x", 64<<10))
	done := make(chan struct{})
	go func() {
		for i := 0; i < 2000; i++ {
			owner.Output("", chunk)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("owner output blocked by a non-reading observer")
	}
	if !ob.WaitClosed(15 * time.Second) {
		t.Fatal("slow observer should be disconnected")
	}
	if err := ob.WriteString("more"); err == nil {
		t.Fatal("writes to a disconnected observer should fail")
	}
}

// 关闭时先写出已入队的消息（关闭原因），且不阻塞调用方
func TestObserverCloseDeliversQueuedMessages(t *testing.T) {
	ws, client := wsPair(t)
	owner := &Session{ID: "s", Mode: nt.Native, Observer: NewObserver("s")}
	ob := &Session{ID: "ob", Mode: nt.Native, WebSocket: ws}
	owner.AttachObserver(ob, func(tail string) { _ = ob.WriteString("hello") })
	owner.Output("", []byte("2data"))
	_ = ob.WriteString("0bye")
	start := time.Now()
	owner.Observer.Del("ob")
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("closing an observer must not block")
	}
	var got []string
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		_, m, err := client.ReadMessage()
		if err != nil {
			break
		}
		got = append(got, string(m))
	}
	if strings.Join(got, "|") != "hello|2data|0bye" {
		t.Fatalf("got %v", got)
	}
}

// 会话关闭时向观察者写关闭通知不阻塞（即使观察者不读）
func TestCloseWritesToStalledObserverDoNotBlock(t *testing.T) {
	ws, _ := wsPair(t)
	owner := &Session{ID: "s", Mode: nt.Native, Observer: NewObserver("s")}
	ob := &Session{ID: "ob", Mode: nt.Native, WebSocket: ws}
	owner.AttachObserver(ob, nil)
	big := []byte(strings.Repeat("y", 1<<20))
	start := time.Now()
	for i := 0; i < 64; i++ {
		_ = ob.WriteBytes(big)
	}
	owner.Observer.Clear()
	if time.Since(start) > time.Second {
		t.Fatal("writing to a stalled observer blocked the caller")
	}
	if !ob.WaitClosed(observerWriteTimeout + 5*time.Second) {
		t.Fatal("stalled observer should be closed")
	}
}
