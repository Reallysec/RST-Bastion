// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package sshd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"next-terminal/server/api"
	"next-terminal/server/common/term"
	"next-terminal/server/global/session"
	"next-terminal/server/i18n"
	"next-terminal/server/model"
	"next-terminal/server/service"

	"github.com/gliderlabs/ssh"
)

// zmodemHeader ZMODEM 十六进制帧头（ZPAD ZPAD ZDLE 'B'），rz/sz 握手的第一帧必然以它开头。
var zmodemHeader = []byte("**\x18B")

const zmodemNotice = "当前会话不允许使用 rz/sz 传输文件，请按 Ctrl+C 结束。"

type Writer struct {
	sessionId    string
	frontSshSess ssh.Session
	backTerm     *term.NextTerminal
	recorder     *term.CommandRecorder
	guard        *service.CommandGuard
	tail         []byte // 上一次输出的末尾几个字节：ZMODEM 帧头可能被拆在两次输出之间
	userId       string
	assetId      string
	// 命令复核：回车之前的内容已先转发，下一次 Read 时等待审批，再转发暂存的回车或 Ctrl+C
	pendingReview *pendingReview
	// 复核结束后短时间内读到的输入是等待期间缓冲下来的（如再次按的回车、重新键入的命令），丢弃，与网页终端一致
	discardUntil time.Time

	// 会话共享：用户自己的输入由 pump 协程读出，与加入者的输入（inject）在 Read 中合流
	pumpOnce sync.Once
	front    chan frontRead
	inject   chan injected
	done     chan struct{}
	doneOnce sync.Once
	pending  []byte // 一次没读完的输入
	pendUser string
	pendFrom *session.Participant // 余下输入的加入者（nil 为用户自己）
	pendErr  error
	// typists 当前行由哪些用户输入（命令复核时排除在审批人之外）
	typists service.LineTypists
}

type frontRead struct {
	data []byte
	err  error
}

type injected struct {
	from *session.Participant
	data []byte
}

type pendingReview struct {
	verdict service.Verdict
	held    byte
	// userId 输入这条命令的人（共享会话里可能是加入者 from）：复核工单的申请人、命令记录都是他
	userId string
	from   *session.Participant
	// checks 决定结果的过滤器（会话的、提交者自己的），typists 输入这一行的用户
	checks  []*service.CommandGuard
	typists []string
}

// reviewDiscardWindow 复核结束后丢弃缓冲输入的时长：缓冲的数据会被立即读到，正常键入不会这么快
const reviewDiscardWindow = 200 * time.Millisecond

func NewWriter(sessionId string, frontSshSess ssh.Session, backSshSess *term.NextTerminal, recorder *term.CommandRecorder, guard *service.CommandGuard, userId, assetId string) *Writer {
	w := &Writer{
		guard:        guard,
		userId:       userId,
		assetId:      assetId,
		sessionId:    sessionId,
		recorder:     recorder,
		frontSshSess: frontSshSess,
		backTerm:     backSshSess,
		inject:       make(chan injected),
		done:         make(chan struct{}),
	}
	return w
}

// Close 会话结束：停止接受加入者的输入
func (w *Writer) Close() {
	w.doneOnce.Do(func() { close(w.done) })
}

var errSessionEnded = errors.New("会话已结束")

// Inject 共享会话中有操作权的加入者 from 的输入
func (w *Writer) Inject(from *session.Participant, p []byte) error {
	data := append([]byte(nil), p...)
	select {
	case w.inject <- injected{from: from, data: data}:
		return nil
	case <-w.done:
		return errSessionEnded
	case <-time.After(5 * time.Second):
		return errors.New("输入繁忙，请稍后再试")
	}
}

// Write 把后端输出写给前端，同时写入录像、监控与命令记录。
// 原实现检测到 rz/sz 握手后进入“传输中”状态，期间输出全部不录像、不记录命令，
// 且直到出现特定结束标记才恢复；伪造一段握手字符即可关闭审计，并绕过会话的上传/下载限制。
// 现在把 ZMODEM 帧头替换为提示文字，客户端收不到握手就不会开始传输，所有输出始终录像。
func (w *Writer) Write(p []byte) (n int, err error) {
	out := p
	joined := append(append([]byte{}, w.tail...), p...)
	if bytes.Contains(joined, zmodemHeader) {
		out = []byte("\r\n" + i18n.T(zmodemNotice) + "\r\n")
	}
	if n := len(zmodemHeader) - 1; len(joined) > n {
		w.tail = append(w.tail[:0], joined[len(joined)-n:]...)
	} else {
		w.tail = append(w.tail[:0], joined...)
	}
	s := string(out)
	if w.backTerm.Recorder != nil {
		if err := w.backTerm.Recorder.WriteData(s); err != nil {
			return 0, err
		}
	}
	api.SendObData(w.sessionId, s)
	w.recorder.Output(out)

	if _, err := w.frontSshSess.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// pump 读取用户自己的输入
func (w *Writer) pump() {
	go func() {
		for {
			buf := make([]byte, 32<<10)
			n, err := w.frontSshSess.Read(buf)
			select {
			case w.front <- frontRead{data: buf[:n], err: err}:
			case <-w.done:
				return
			}
			if err != nil {
				return
			}
		}
	}()
}

// next 取下一段输入：用户自己的（pump 读出）或加入者的（Inject）。
// 复核结束后短时间内到达的输入是等待期间缓冲下来的（如再次按的回车、重新键入的命令），丢弃，与网页终端一致
func (w *Writer) next() error {
	for len(w.pending) == 0 && w.pendErr == nil {
		select {
		case r := <-w.front:
			if r.err == nil && time.Now().Before(w.discardUntil) {
				continue
			}
			w.pending, w.pendUser, w.pendFrom, w.pendErr = r.data, w.userId, nil, r.err
		case in := <-w.inject:
			if in.from == nil || time.Now().Before(w.discardUntil) {
				continue
			}
			w.pending, w.pendUser, w.pendFrom = in.data, in.from.UserId, in.from
		case <-w.done:
			// 会话已结束（否则 pump 退出后这里永远阻塞，协程与管道泄漏）
			return io.EOF
		}
	}
	return nil
}

// Read 读取用户与加入者的输入转发给远端。两者经过同样的命令过滤、复核与告警，结果记在输入它的用户名下：
// 将要执行的命令被拒绝时不转发回车，改发 Ctrl+C 作废这一行；
// 需要复核时先转发回车之前的内容，等审批有了结果再转发回车（通过）或 Ctrl+C（驳回、超时），复核工单的申请人是输入者。
// 等待期间不读取输入（内置 SSH 不支持按 Ctrl+C 撤回），之后键入的内容在审批结束后才转发
func (w *Writer) Read(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.pumpOnce.Do(func() {
		w.front = make(chan frontRead)
		w.pump()
	})
	if r := w.pendingReview; r != nil {
		w.pendingReview = nil
		p[0] = w.review(r)
		w.typists.Reset()
		w.recorder.InputBy(r.userId, p[:1])
		return 1, nil
	}
	if err := w.next(); err != nil {
		return 0, err
	}
	userId, from := w.pendUser, w.pendFrom
	n = copy(p, w.pending)
	w.pending = w.pending[n:]
	if n > 0 {
		live := session.GlobalSessionManager.GetById(w.sessionId)
		if live != nil {
			live.Touch()
		}
		// 加入者的输入还要通过他自己授权上的命令过滤器，取最严格的结果
		checks, observers := service.ShareGuards(live, w.guard, from)
		v := service.EvaluateShared(w.recorder, p[:n], checks, observers)
		switch v.Action {
		case model.CommandRuleReject:
			p[0] = 0x03
			n = 1
			w.pending = nil
			w.notice(service.CommandBlockedNotice(v.Command))
			service.SessionCommandService.RecordBlocked(w.sessionId, userId, w.assetId, v.Command)
		case model.CommandRuleReview:
			// 回车之后的输入丢弃
			w.pending = nil
			w.typists.Note(userId, p[:v.Hold])
			r := &pendingReview{verdict: v, held: p[v.Hold], userId: userId, from: from, checks: checks, typists: w.typists.Users()}
			if v.Hold == 0 {
				p[0] = w.review(r)
				w.typists.Reset()
				n = 1
			} else {
				n = v.Hold
				w.pendingReview = r
			}
		}
		for _, cmd := range v.Alerts {
			service.SessionCommandService.TagCommand(w.sessionId, cmd, model.CommandRuleAlert)
			go service.CommandAlert(w.sessionId, userId, w.assetId, cmd)
		}
		if v.Action != model.CommandRuleReview {
			w.typists.Note(userId, p[:n])
		}
		// 这次输入里的回车提交的命令记在输入它的用户名下
		w.recorder.InputBy(userId, p[:n])
	}
	if len(w.pending) > 0 {
		// 余下的输入下次再读；错误等余下的读完再返回
		return n, nil
	}
	err, w.pendErr = w.pendErr, nil
	return n, err
}

// notice 在用户终端、录像和监控里显示一行提示
func (w *Writer) notice(s string) {
	_, _ = w.frontSshSess.Write([]byte(s))
	if w.backTerm.Recorder != nil {
		_ = w.backTerm.Recorder.WriteData(s)
	}
	api.SendObData(w.sessionId, s)
}

// review 等待复核结果，返回要转发给远端的字节：通过且执行前的检查都通过时为暂存的回车，否则为 Ctrl+C。
// 加入者提交的复核在他失去操作权、被移出或离开时取消
func (w *Writer) review(r *pendingReview) byte {
	defer func() { w.discardUntil = time.Now().Add(reviewDiscardWindow) }()
	ctx, cancel := context.WithCancel(w.frontSshSess.Context())
	defer cancel()
	if r.from != nil {
		r.from.SetReviewCancel(cancel)
		defer r.from.SetReviewCancel(nil)
	}
	// 等回显追上，以将要执行的那一行为准
	v := service.SettleShared(ctx, w.recorder, r.verdict, r.checks)
	if v.Action == model.CommandRuleReject {
		w.notice(service.CommandBlockedNotice(v.Command))
		service.SessionCommandService.RecordBlocked(w.sessionId, r.userId, w.assetId, v.Command)
		return 0x03
	}
	w.notice(service.CommandReviewWaitingNotice(v.Command, false))
	service.SetCommandReviewTypists(w.sessionId, r.typists)
	ticketId := ""
	st := service.ReviewCommand(ctx, w.sessionId, r.userId, w.assetId, v.Command, v.Typed, func(id string) { ticketId = id })
	service.SetCommandReviewTypists(w.sessionId, nil)
	notice := service.CommandReviewResultNotice(st)
	if st == model.TicketApproved {
		reason := ""
		if !service.ReviewedLineUnchanged(w.recorder, v) {
			st, reason = service.ReviewLineChanged, "命令行已变化，与审批内容不符"
			notice = service.CommandReviewResultNotice(st)
		} else if reason = service.ApprovedCommandBlocked(ctx, w.sessionId, r.from); reason != "" {
			st, notice = model.TicketCanceled, service.CommandNotExecutedNotice(reason)
		}
		if reason != "" {
			service.MarkReviewNotExecuted(ticketId, reason)
		}
	}
	w.notice(notice)
	if st == model.TicketApproved {
		service.SessionCommandService.TagCommand(w.sessionId, v.Command, model.TicketApproved)
		return r.held
	}
	service.SessionCommandService.RecordReview(w.sessionId, r.userId, w.assetId, v.Command, service.ReviewRecordStatus(st))
	return 0x03
}
