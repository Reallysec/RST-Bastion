// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"strconv"
	"sync"

	"next-terminal/server/common/guacamole"
	"next-terminal/server/global/session"
)

// GuacamoleHandler 把 guacd 的指令转发给浏览器。
// 所有写 WebSocket 的地方都经由 session.Session（同一把锁）：gorilla/websocket 不允许并发写，
// 原实现这里直接写 ws，与强制断开时 WriteCloseMessage 的写入并发，会 panic 导致进程退出。
type GuacamoleHandler struct {
	sess   *session.Session
	tunnel *guacamole.Tunnel
	ctx    context.Context
	cancel context.CancelFunc
	start  *guacStart
}

// NewGuacamoleHandler start 为空时不跟踪连接是否真正建立（监控等加入已有连接的场景）
func NewGuacamoleHandler(sess *session.Session, tunnel *guacamole.Tunnel, start *guacStart) *GuacamoleHandler {
	ctx, cancel := context.WithCancel(context.Background())
	return &GuacamoleHandler{
		sess:   sess,
		tunnel: tunnel,
		ctx:    ctx,
		cancel: cancel,
		start:  start,
	}
}

func (r GuacamoleHandler) Start() {
	go func() {
		for {
			select {
			case <-r.ctx.Done():
				return
			default:
				instruction, err := r.tunnel.Read()
				if err != nil {
					reason := base64.StdEncoding.EncodeToString([]byte("远程连接已关闭"))
					errIns := guacamole.NewInstruction("error", reason, strconv.Itoa(TunnelClosed))
					_ = r.sess.WriteString(errIns.String())
					disconnect := guacamole.NewInstruction("disconnect")
					_ = r.sess.WriteString(disconnect.String())
					return
				}
				if len(instruction) == 0 {
					continue
				}
				if r.start != nil && !r.start.observe(instruction) {
					// 收到画面但登记为已连接失败（会话已被取消或结束）：不再转发，通知浏览器断开
					_ = r.tunnel.Close()
					reason := base64.StdEncoding.EncodeToString([]byte("会话已取消"))
					errIns := guacamole.NewInstruction("error", reason, strconv.Itoa(NewTunnelError))
					_ = r.sess.WriteString(errIns.String())
					disconnect := guacamole.NewInstruction("disconnect")
					_ = r.sess.WriteString(disconnect.String())
					return
				}
				if err := r.sess.WriteBytes(instruction); err != nil {
					return
				}
			}
		}
	}()
}

func (r GuacamoleHandler) Stop() {
	r.cancel()
}

const (
	guacPending = iota // guacd 握手完成，还没有收到画面
	guacLive           // 收到第一帧，已登记为已连接
	guacEnded          // 已结束（只能从这里结束一次）
)

var (
	guacSyncPrefix  = []byte("4.sync,")
	guacErrorPrefix = []byte("5.error,")
)

// guacStart 判断 guacd 连接是否真正建立。
//
// guacd 握手（ready）只说明 guacd 接受了请求，它连接目标（RDP 等）是在这之后：目标不可达时只会发回
// error 指令（如 519），不会有任何画面。所以收到第一条 sync（第一帧画面结束）才算连上，
// 这时才把会话写成已连接、记最后接入时间；此前结束的连接按失败处理，原因取 guacd 的 error 指令。
//
// 转发协程调用 observe，处理浏览器 WebSocket 的主协程调用 end，二者用同一把锁，
// 不会出现“刚登记为已连接、同时又按未连接失败处理”的情况。
type guacStart struct {
	mu      sync.Mutex
	phase   int
	errCode int
	errMsg  string
	// promote 收到第一帧时调用（持有锁），返回是否成功登记为已连接
	promote func() bool
}

func newGuacStart(promote func() bool) *guacStart {
	return &guacStart{promote: promote}
}

// observe 检查 guacd 发来的一条指令；返回 false 表示应停止转发（登记已连接失败）
func (g *guacStart) observe(instruction []byte) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.phase != guacPending {
		return true
	}
	switch {
	case bytes.HasPrefix(instruction, guacErrorPrefix):
		ins := (&guacamole.Instruction{}).Parse(string(instruction))
		if len(ins.Args) >= 2 && g.errCode == 0 {
			g.errMsg = ins.Args[0]
			if code, err := strconv.Atoi(ins.Args[1]); err == nil && code > 0 {
				g.errCode = code
			}
		}
	case bytes.HasPrefix(instruction, guacSyncPrefix):
		if g.promote() {
			g.phase = guacLive
			return true
		}
		g.phase = guacEnded
		return false
	}
	return true
}

// end 连接结束时调用一次。live 为 true 表示连接曾真正建立（已登记为在线会话，由调用方按正常关闭处理）；
// 否则返回失败码和原因：有 guacd 的 error 指令时用它的状态码和描述，没有时用 fallbackCode 和“连接未完成”。
func (g *guacStart) end(fallbackCode int) (live bool, code int, reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	prev := g.phase
	g.phase = guacEnded
	if prev == guacLive {
		return true, 0, ""
	}
	code, reason = fallbackCode, "连接未完成"
	if g.errCode > 0 {
		code = g.errCode
	}
	if g.errMsg != "" {
		reason += "：" + g.errMsg
	}
	return false, code, reason
}
