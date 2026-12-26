// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package session

import (
	"errors"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Participant 通过共享加入在线会话的用户（一个浏览器连接一个）
type Participant struct {
	ID       string
	ShareId  string
	UserId   string
	ClientIP string
	Joined   time.Time
	// Conn 加入者的连接，挂在会话的 Observer 下：输出与会话结束通知沿用监控的路径
	Conn *Session

	control atomic.Bool
	// Keys 按键次数（终端为输入的字节数），Clicks 鼠标点击次数
	Keys   atomic.Int64
	Clicks atomic.Int64
	// inputNoted 本次获得操作权后是否已经记过「开始输入」
	inputNoted atomic.Bool

	kickOnce sync.Once
	kick     func(reason string)
	notify   func(control bool)

	// guard 加入者自己授权上的命令过滤器（service.CommandGuard，nil 表示不过滤）；获得操作权时加载
	guard atomic.Pointer[guardBox]
	// cancelReview 加入者提交、正在等待复核的命令的取消函数：失去操作权、被移出、离开时调用
	reviewMu     sync.Mutex
	cancelReview func()
}

// NewParticipant kick 断开加入者的连接，notify 通知其操作权变化；两者都可以为 nil
func NewParticipant(id, shareId, userId, clientIP string, conn *Session, control bool, kick func(string), notify func(bool)) *Participant {
	p := &Participant{ID: id, ShareId: shareId, UserId: userId, ClientIP: clientIP, Joined: time.Now(), Conn: conn, kick: kick, notify: notify}
	p.control.Store(control)
	return p
}

// Control 当前是否可以操作
func (p *Participant) Control() bool {
	return p.control.Load()
}

// SetControl 修改操作权并通知加入者；没有变化时不通知。收回时取消他正在等待复核的命令
func (p *Participant) SetControl(on bool) {
	if !on {
		p.CancelReview()
	}
	if p.control.Swap(on) == on {
		return
	}
	if on {
		p.inputNoted.Store(false)
	}
	if p.notify != nil {
		p.notify(on)
	}
}

// guardBox 允许保存 nil
type guardBox struct{ v any }

// SetGuard 设置加入者自己授权上的命令过滤器（nil 表示不过滤）
func (p *Participant) SetGuard(g any) {
	p.guard.Store(&guardBox{v: g})
}

// Guard 加入者自己授权上的命令过滤器，未设置时为 nil
func (p *Participant) Guard() any {
	if b := p.guard.Load(); b != nil {
		return b.v
	}
	return nil
}

// SetReviewCancel 登记加入者正在等待复核的命令的取消函数，nil 表示复核已结束
func (p *Participant) SetReviewCancel(f func()) {
	p.reviewMu.Lock()
	p.cancelReview = f
	p.reviewMu.Unlock()
}

// CancelReview 取消加入者正在等待复核的命令（撤回工单、命令不执行）
func (p *Participant) CancelReview() {
	p.reviewMu.Lock()
	f := p.cancelReview
	p.reviewMu.Unlock()
	if f != nil {
		f()
	}
}

// NoteInput 记一次输入，返回是否为本次获得操作权后的第一次输入（需要写协作记录）
func (p *Participant) NoteInput() bool {
	return !p.inputNoted.Swap(true)
}

// Kick 断开加入者，只执行一次
func (p *Participant) Kick(reason string) {
	p.CancelReview()
	p.kickOnce.Do(func() {
		if p.kick != nil {
			p.kick(reason)
		}
	})
}

// ErrInputUnsupported 会话不支持加入者输入（如图形会话的输入直接经由 guacd）
var ErrInputUnsupported = errors.New("会话不支持协同输入")

// AddParticipant 登记加入者
func (s *Session) AddParticipant(p *Participant) {
	s.participants.Store(p.ID, p)
}

// DelParticipant 移除加入者（不断开连接）
func (s *Session) DelParticipant(id string) {
	if v, ok := s.participants.LoadAndDelete(id); ok {
		v.(*Participant).CancelReview()
	}
}

// GetParticipant 按 ID 查找加入者
func (s *Session) GetParticipant(id string) *Participant {
	if v, ok := s.participants.Load(id); ok {
		return v.(*Participant)
	}
	return nil
}

// Participants 当前的加入者，按加入时间排序
func (s *Session) Participants() []*Participant {
	var out []*Participant
	s.participants.Range(func(_, v interface{}) bool {
		out = append(out, v.(*Participant))
		return true
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Joined.Before(out[j].Joined) })
	return out
}

// CountParticipants 某个共享当前的加入者数量
func (s *Session) CountParticipants(shareId string) int {
	n := 0
	s.participants.Range(func(_, v interface{}) bool {
		if v.(*Participant).ShareId == shareId {
			n++
		}
		return true
	})
	return n
}

// WriteInput 以加入者 from 的身份向会话输入（字符终端）。会话未设置输入入口时返回 ErrInputUnsupported
func (s *Session) WriteInput(from *Participant, p []byte) error {
	f := s.input.Load()
	if f == nil {
		return ErrInputUnsupported
	}
	return (*f)(from, p)
}

// SetInput 设置字符终端的输入入口，供加入者协同输入：命令按 from.UserId 记录，
// 命令过滤同时用会话的过滤器与 from 自己授权上的过滤器，复核期间 from 失去操作权时不执行
func (s *Session) SetInput(f func(from *Participant, p []byte) error) {
	s.input.Store(&f)
}

// maxTail 保留的最近终端输出，新加入者先看到这一段，而不是空白屏幕
const maxTail = 32 << 10

// SetTailEnabled 开始或停止保留最近输出。只在会话有进行中的共享时保留：加入者看到的是共享创建之后的输出，
// 不是共享之前的内容；停止时清空
func (s *Session) SetTailEnabled(on bool) {
	s.tailMu.Lock()
	defer s.tailMu.Unlock()
	s.tailOn.Store(on)
	if !on {
		s.tail = nil
	}
}

// Output 字符终端的一段输出：有共享时追加到最近输出，并发给全部观察者（msg 为发给观察者的消息）。
// 观察者是异步写，这里不会被慢速观察者卡住。与 AttachObserver 共用 tailMu，
// 新加入者先收到最近输出、再收到之后的输出，既不重复也不乱序
func (s *Session) Output(out string, msg []byte) {
	s.tailMu.Lock()
	defer s.tailMu.Unlock()
	if s.tailOn.Load() {
		s.tail = append(s.tail, out...)
		if n := len(s.tail); n > maxTail {
			s.tail = append(s.tail[:0], s.tail[n-maxTail:]...)
		}
	}
	if s.Observer != nil {
		s.Observer.Range(func(_ string, ob *Session) {
			_ = ob.WriteBytes(msg)
		})
	}
}

// AttachObserver 把 conn 登记为观察者（改为异步写）。before 不为 nil 时，在登记之前、同一把锁内以最近输出调用，
// 用于先发送加入消息和最近输出
func (s *Session) AttachObserver(conn *Session, before func(tail string)) {
	s.tailMu.Lock()
	defer s.tailMu.Unlock()
	conn.startAsyncWrite()
	if before != nil {
		before(s.tailLocked())
	}
	if s.Observer != nil {
		s.Observer.Add(conn)
	}
}

// Tail 最近的终端输出
func (s *Session) Tail() string {
	s.tailMu.Lock()
	defer s.tailMu.Unlock()
	return s.tailLocked()
}

// tailLocked 超出保留长度被截断时从第一个换行之后开始，避免从转义序列中间开始显示
func (s *Session) tailLocked() string {
	out := string(s.tail)
	if len(s.tail) >= maxTail {
		if i := strings.IndexByte(out, '\n'); i >= 0 {
			out = out[i+1:]
		}
	}
	return out
}
