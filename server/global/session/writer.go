// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package session

import (
	"errors"
	"sync"
	"time"

	"next-terminal/server/common/nt"

	"github.com/gorilla/websocket"
)

// 观察者（管理员实时监控、共享会话的加入者）的连接改为异步写：
// 消息进入有界队列，由单独的协程写出，每次写设置期限。
// 字符终端的输出由所有者的会话协程逐个写给观察者，原来同步写时，一个不读数据的观察者会卡住所有者的输出；
// 会话关闭时向观察者写关闭通知也会被卡住。现在队列满或写超时就断开这个观察者，不影响会话本身。
// 队列长度：字符终端按输出块入队；图形会话按 guacd 指令入队（guacd 按客户端的 sync 确认控制帧率，正常不会积压）。
// 用变量是为了测试时调小
var (
	terminalQueue = 1024
	guacQueue     = 4096
)

const (
	// observerWriteTimeout 一次写的期限
	observerWriteTimeout = 10 * time.Second
	// observerDrainTimeout 关闭时写出剩余消息（如关闭原因）的总期限
	observerDrainTimeout = 2 * time.Second
)

var (
	// ErrSlowObserver 观察者跟不上输出，已被断开
	ErrSlowObserver = errors.New("观察者接收过慢，已断开")
	errWriterClosed = errors.New("连接已关闭")
)

type asyncWriter struct {
	queue   chan []byte
	closing chan struct{}
	once    sync.Once
	done    chan struct{}
}

// startAsyncWrite 把连接改为异步写（登记为观察者时调用）。没有 WebSocket 或已经是异步写时不做任何事
func (s *Session) startAsyncWrite() {
	if s.WebSocket == nil {
		return
	}
	size := terminalQueue
	if s.Mode != nt.Native && s.Mode != nt.Terminal {
		size = guacQueue
	}
	w := &asyncWriter{queue: make(chan []byte, size), closing: make(chan struct{}), done: make(chan struct{})}
	if !s.async.CompareAndSwap(nil, w) {
		return
	}
	go s.writeLoop(w)
}

func (s *Session) writeLoop(w *asyncWriter) {
	defer close(w.done)
	defer func() { _ = s.WebSocket.Close() }()
	for {
		select {
		case m := <-w.queue:
			_ = s.WebSocket.SetWriteDeadline(time.Now().Add(observerWriteTimeout))
			if err := s.WebSocket.WriteMessage(websocket.TextMessage, m); err != nil {
				w.stop()
				return
			}
		case <-w.closing:
			// 写出已入队的消息（关闭原因等），总共最多 observerDrainTimeout
			_ = s.WebSocket.SetWriteDeadline(time.Now().Add(observerDrainTimeout))
			for {
				select {
				case m := <-w.queue:
					if err := s.WebSocket.WriteMessage(websocket.TextMessage, m); err != nil {
						return
					}
				default:
					return
				}
			}
		}
	}
}

func (w *asyncWriter) stop() {
	w.once.Do(func() { close(w.closing) })
}

// enqueue 入队，不阻塞。队列满时断开连接（慢速观察者）
func (s *Session) enqueue(w *asyncWriter, m []byte) error {
	select {
	case <-w.closing:
		return errWriterClosed
	default:
	}
	select {
	case w.queue <- m:
		return nil
	default:
		w.stop()
		// 不等写协程：直接关闭底层连接，正在阻塞的写立即失败
		_ = s.WebSocket.Close()
		return ErrSlowObserver
	}
}

// closeAsync 异步写的连接：写出已入队的消息后关闭（不阻塞调用方）。返回是否为异步写
func (s *Session) closeAsync() bool {
	w := s.async.Load()
	if w == nil {
		return false
	}
	w.stop()
	return true
}

// WaitClosed 等待异步写的连接关闭（测试用；同步写的连接立即返回）
func (s *Session) WaitClosed(timeout time.Duration) bool {
	w := s.async.Load()
	if w == nil {
		return true
	}
	select {
	case <-w.done:
		return true
	case <-time.After(timeout):
		return false
	}
}
