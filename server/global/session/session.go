// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package session

import (
	"next-terminal/server/common/guacamole"
	"next-terminal/server/common/term"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"next-terminal/server/dto"
)

type Session struct {
	ID           string
	Protocol     string
	Mode         string
	WebSocket    *websocket.Conn
	GuacdTunnel  *guacamole.Tunnel
	NextTerminal *term.NextTerminal
	Observer     *Manager
	mutex        sync.Mutex

	Uptime   int64
	Hostname string

	// 建立时间与最近一次用户输入（Unix 秒），用于空闲超时和最长会话时长
	started    int64
	lastActive atomic.Int64

	// Closer 会话关闭时额外执行的清理（如数据库代理断开客户端与上游连接），可为空
	Closer func()
	// 会话共享：加入者、字符终端的输入入口、最近的终端输出（见 participant.go）
	participants sync.Map
	input        atomic.Pointer[func(from *Participant, p []byte) error]
	tailMu       sync.Mutex
	tail         []byte
	// tailOn 会话有进行中的共享时才保留最近输出（见 participant.go）
	tailOn atomic.Bool

	// async 观察者连接的异步写（见 writer.go）；为 nil 时同步写
	async atomic.Pointer[asyncWriter]
}

// Touch 记录一次用户输入
func (s *Session) Touch() {
	s.lastActive.Store(time.Now().Unix())
}

// Started 会话登记到管理器的时间
func (s *Session) Started() time.Time {
	return time.Unix(s.started, 0)
}

// LastActive 最近一次用户输入的时间（尚无输入时为建立时间）
func (s *Session) LastActive() time.Time {
	return time.Unix(s.lastActive.Load(), 0)
}

func (s *Session) WriteMessage(msg dto.Message) error {
	if s.WebSocket == nil {
		return nil
	}
	if w := s.async.Load(); w != nil {
		return s.enqueue(w, []byte(msg.ToString()))
	}
	defer s.mutex.Unlock()
	s.mutex.Lock()
	message := []byte(msg.ToString())
	return s.WebSocket.WriteMessage(websocket.TextMessage, message)
}

func (s *Session) WriteString(str string) error {
	return s.WriteBytes([]byte(str))
}

// WriteBytes 写一条文本帧。会话的 WebSocket 只能经由 WriteMessage/WriteString/WriteBytes 写入（共用一把锁），
// gorilla/websocket 不支持并发写。
func (s *Session) WriteBytes(message []byte) error {
	if s.WebSocket == nil {
		return nil
	}
	if w := s.async.Load(); w != nil {
		return s.enqueue(w, message)
	}
	defer s.mutex.Unlock()
	s.mutex.Lock()
	return s.WebSocket.WriteMessage(websocket.TextMessage, message)
}

func (s *Session) Close() {
	if s.Closer != nil {
		s.Closer()
	}
	if s.GuacdTunnel != nil {
		_ = s.GuacdTunnel.Close()
	}
	if s.NextTerminal != nil {
		s.NextTerminal.Close()
	}
	// 异步写的连接由写协程写出剩余消息后关闭
	if s.WebSocket != nil && !s.closeAsync() {
		_ = s.WebSocket.Close()
	}
}

type Manager struct {
	id       string
	sessions sync.Map
	// closing 正在关闭的会话（已取出、断开状态还没写入数据库），值为进行中的关闭次数
	closing   map[string]int
	closingMu sync.Mutex
}

// MarkClosing 开始关闭会话，与 DoneClosing 成对调用
func (m *Manager) MarkClosing(id string) {
	m.closingMu.Lock()
	defer m.closingMu.Unlock()
	if m.closing == nil {
		m.closing = map[string]int{}
	}
	m.closing[id]++
}

func (m *Manager) DoneClosing(id string) {
	m.closingMu.Lock()
	defer m.closingMu.Unlock()
	if m.closing[id] <= 1 {
		delete(m.closing, id)
	} else {
		m.closing[id]--
	}
}

// IsClosing 会话是否正在关闭
func (m *Manager) IsClosing(id string) bool {
	m.closingMu.Lock()
	defer m.closingMu.Unlock()
	return m.closing[id] > 0
}

// ClosingByOthers 除调用方自己（已 MarkClosing）之外，还有别的关闭正在进行
func (m *Manager) ClosingByOthers(id string) bool {
	m.closingMu.Lock()
	defer m.closingMu.Unlock()
	return m.closing[id] > 1
}

func NewManager() *Manager {
	return &Manager{}
}

func NewObserver(id string) *Manager {
	return &Manager{
		id: id,
	}
}

func (m *Manager) GetById(id string) *Session {
	value, ok := m.sessions.Load(id)
	if ok {
		return value.(*Session)
	}
	return nil
}

func (m *Manager) Add(s *Session) {
	if s.started == 0 {
		s.started = time.Now().Unix()
		s.lastActive.Store(s.started)
	}
	// 观察者管理器（NewObserver 创建，id 为被观察的会话）里的连接改为异步写
	if m.id != "" {
		s.startAsyncWrite()
	}
	m.sessions.Store(s.ID, s)
}

func (m *Manager) Del(id string) {
	session := m.GetById(id)
	if session != nil {
		session.Close()
		if session.Observer != nil {
			session.Observer.Clear()
		}
	}
	m.sessions.Delete(id)
}

// Take 取出会话并从管理器中移除，不关闭连接（调用方负责关闭）
func (m *Manager) Take(id string) *Session {
	if v, ok := m.sessions.LoadAndDelete(id); ok {
		return v.(*Session)
	}
	return nil
}

func (m *Manager) Clear() {
	m.sessions.Range(func(key, value interface{}) bool {
		if session, ok := value.(*Session); ok {
			session.Close()
		}
		m.sessions.Delete(key)
		return true
	})
}

func (m *Manager) Range(f func(key string, value *Session)) {
	m.sessions.Range(func(key, value interface{}) bool {
		if session, ok := value.(*Session); ok {
			f(key.(string), session)
		}
		return true
	})
}

var GlobalSessionManager *Manager

func init() {
	GlobalSessionManager = NewManager()
}
