// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"bytes"
	"context"
	"sync"
	"time"
	"unicode/utf8"

	"next-terminal/server/common/term"
	"next-terminal/server/dto"
	"next-terminal/server/global/session"
	"next-terminal/server/model"
	"next-terminal/server/service"
)

type TermHandler struct {
	sessionId    string
	isRecording  bool
	sess         *session.Session
	nextTerminal *term.NextTerminal
	ctx          context.Context
	cancel       context.CancelFunc
	dataChan     chan rune
	tick         *time.Ticker
	buf          bytes.Buffer
	recorder     *term.CommandRecorder
	guard        *service.CommandGuard
	userId       string
	assetId      string
	// 命令复核：等待审批期间的输入丢弃（Ctrl+C 撤回），reviewing 为复核工单 ID（工单创建前为 "-"），reviewUser 为提交命令的人
	reviewMu   sync.Mutex
	reviewing  string
	reviewUser string

	// 会话共享：加入者与所有者的输入串行写入（命令按提交它的用户记录，见 WriteAs）
	writeMu sync.Mutex
	// typists 当前行由哪些用户输入（命令复核时排除在审批人之外）
	typists service.LineTypists
}

// NewTermHandler sess 必须是已登记的会话：写 WebSocket 一律经由 sess（与强制断开时的写入共用一把锁）
func NewTermHandler(userId, assetId, sessionId string, cols int, isRecording bool, sess *session.Session, nextTerminal *term.NextTerminal, guard *service.CommandGuard) *TermHandler {
	ctx, cancel := context.WithCancel(context.Background())
	tick := time.NewTicker(time.Millisecond * time.Duration(60))

	h := &TermHandler{
		sessionId:    sessionId,
		isRecording:  isRecording,
		sess:         sess,
		nextTerminal: nextTerminal,
		ctx:          ctx,
		cancel:       cancel,
		dataChan:     make(chan rune),
		tick:         tick,
		guard:        guard,
		userId:       userId,
		assetId:      assetId,
	}
	h.recorder = service.SessionCommandService.NewRecorder(sessionId, userId, assetId, cols)
	return h
}

func (r *TermHandler) Start() {
	go r.readFormTunnel()
	go r.writeToWebsocket()
}

func (r *TermHandler) Stop() {
	r.tick.Stop()
	r.cancel()
	service.SessionCommandService.ForgetSession(r.sessionId)
}

func (r *TermHandler) readFormTunnel() {
	for {
		select {
		case <-r.ctx.Done():
			return
		default:
			rn, size, err := r.nextTerminal.StdoutReader.ReadRune()
			if err != nil {
				return
			}
			if size > 0 {
				// 写协程退出后不再阻塞在发送上，避免每个会话结束都遗留一个协程
				select {
				case r.dataChan <- rn:
				case <-r.ctx.Done():
					return
				}
			}
		}
	}
}

func (r *TermHandler) writeToWebsocket() {
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-r.tick.C:
			s := r.buf.String()
			if s == "" {
				continue
			}
			if err := r.SendMessageToWebSocket(dto.NewMessage(Data, s)); err != nil {
				return
			}
			// 录屏
			if r.isRecording {
				_ = r.nextTerminal.Recorder.WriteData(s)
			}
			// 监控
			SendObData(r.sessionId, s)
			r.recorder.Output([]byte(s))
			r.buf.Reset()
		case data := <-r.dataChan:
			if data != utf8.RuneError {
				p := make([]byte, utf8.RuneLen(data))
				utf8.EncodeRune(p, data)
				r.buf.Write(p)
			} else {
				r.buf.Write([]byte("@"))
			}
		}
	}
}

func (r *TermHandler) Write(input []byte) error {
	return r.WriteAs(nil, input)
}

// WriteAs 以 from 的身份输入：from 为 nil 时是会话所有者，否则是共享会话中有操作权的加入者。
// 命令过滤、复核、告警与所有者一致，结果都记在输入者名下：这次输入里的回车提交的命令记在他名下
// （即使回显换行时别人刚按过回车），被拦截、需要复核的命令同样以他为申请人。
// 加入者的输入还要通过他自己授权上的命令过滤器，取最严格的结果（见 service.EvaluateShared）
func (r *TermHandler) WriteAs(from *session.Participant, input []byte) error {
	userId := r.userId
	if from != nil {
		userId = from.UserId
	}
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	// 命令复核等待审批期间不转发任何输入；Ctrl+C 撤回复核（只接受提交者本人或会话所有者）
	r.reviewMu.Lock()
	reviewing, reviewUser := r.reviewing, r.reviewUser
	r.reviewMu.Unlock()
	if reviewing != "" {
		if reviewing != "-" && bytes.IndexByte(input, 0x03) >= 0 && (userId == reviewUser || userId == r.userId) {
			service.WithdrawCommandReview(reviewing)
		}
		return nil
	}
	checks, observers := service.ShareGuards(r.sess, r.guard, from)
	v := service.EvaluateShared(r.recorder, input, checks, observers)
	switch v.Action {
	case model.CommandRuleReject:
		// 命令过滤：将要执行的命令被拒绝时不转发回车，改发 Ctrl+C 作废这一行
		input = []byte{0x03}
		r.notice(service.CommandBlockedNotice(v.Command))
		service.SessionCommandService.RecordBlocked(r.sessionId, userId, r.assetId, v.Command)
	case model.CommandRuleReview:
		// 回车之前的内容照常转发，回车等审批通过后再发
		held := input[v.Hold : v.Hold+1]
		input = input[:v.Hold]
		r.typists.Note(userId, input)
		typists := r.typists.Users()
		r.reviewMu.Lock()
		r.reviewing, r.reviewUser = "-", userId
		r.reviewMu.Unlock()
		go r.review(from, userId, checks, typists, v, append([]byte{}, held...))
	}
	for _, cmd := range v.Alerts {
		service.SessionCommandService.TagCommand(r.sessionId, cmd, model.CommandRuleAlert)
		go service.CommandAlert(r.sessionId, userId, r.assetId, cmd)
	}
	if len(input) == 0 {
		return nil
	}
	// 正常的字符输入
	if v.Action != model.CommandRuleReview {
		r.typists.Note(userId, input)
	}
	r.recorder.InputBy(userId, input)
	_, err := r.nextTerminal.Write(input)
	return err
}

// notice 在用户终端、录像和监控里显示一行提示
func (r *TermHandler) notice(s string) {
	_ = r.SendMessageToWebSocket(dto.NewMessage(Data, s))
	if r.isRecording {
		_ = r.nextTerminal.Recorder.WriteData(s)
	}
	SendObData(r.sessionId, s)
}

// sendAs 复核结束后转发暂存的回车或 Ctrl+C（与输入串行）
func (r *TermHandler) sendAs(userId string, p []byte) {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	r.typists.Reset()
	r.recorder.InputBy(userId, p)
	_, _ = r.nextTerminal.Write(p)
}

// review 等待命令复核结果：通过且执行前的检查都通过后发出暂存的回车，否则发 Ctrl+C 作废这一行。会话关闭时撤回工单。
// userId 为提交命令的人（共享会话里可能是加入者 from），复核工单的申请人与命令记录都是他；
// typists 为输入这一行的用户，与申请人一起排除在审批人之外。
// 加入者提交的复核在他失去操作权、被移出或离开时取消
func (r *TermHandler) review(from *session.Participant, userId string, checks []*service.CommandGuard, typists []string, v service.Verdict, held []byte) {
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	if from != nil {
		from.SetReviewCancel(cancel)
		defer from.SetReviewCancel(nil)
	}
	defer func() {
		r.reviewMu.Lock()
		r.reviewing, r.reviewUser = "", ""
		r.reviewMu.Unlock()
	}()
	// 等回显追上，以将要执行的那一行为准
	v = service.SettleShared(ctx, r.recorder, v, checks)
	if r.ctx.Err() != nil {
		return
	}
	if v.Action == model.CommandRuleReject {
		r.notice(service.CommandBlockedNotice(v.Command))
		service.SessionCommandService.RecordBlocked(r.sessionId, userId, r.assetId, v.Command)
		r.sendAs(userId, []byte{0x03})
		return
	}
	r.notice(service.CommandReviewWaitingNotice(v.Command, true))
	service.SetCommandReviewTypists(r.sessionId, typists)
	ticketId := ""
	st := service.ReviewCommand(ctx, r.sessionId, userId, r.assetId, v.Command, v.Typed, func(id string) {
		ticketId = id
		r.reviewMu.Lock()
		r.reviewing = id
		r.reviewMu.Unlock()
	})
	service.SetCommandReviewTypists(r.sessionId, nil)
	if r.ctx.Err() != nil {
		return
	}
	notice := service.CommandReviewResultNotice(st)
	if st == model.TicketApproved {
		reason := ""
		if !service.ReviewedLineUnchanged(r.recorder, v) {
			st, reason = service.ReviewLineChanged, "命令行已变化，与审批内容不符"
			notice = service.CommandReviewResultNotice(st)
		} else if reason = service.ApprovedCommandBlocked(ctx, r.sessionId, from); reason != "" {
			st, notice = model.TicketCanceled, service.CommandNotExecutedNotice(reason)
		}
		if reason != "" {
			service.MarkReviewNotExecuted(ticketId, reason)
		}
	}
	r.notice(notice)
	if st == model.TicketApproved {
		service.SessionCommandService.TagCommand(r.sessionId, v.Command, model.TicketApproved)
		r.sendAs(userId, held)
		return
	}
	service.SessionCommandService.RecordReview(r.sessionId, userId, r.assetId, v.Command, service.ReviewRecordStatus(st))
	r.sendAs(userId, []byte{0x03})
}

func (r *TermHandler) WindowChange(h int, w int) error {
	r.recorder.Resize(w)
	return r.nextTerminal.WindowChange(h, w)
}

func (r *TermHandler) SendRequest() error {
	_, _, err := r.nextTerminal.SshClient.Conn.SendRequest("keepalive@openssh.com", true, nil)
	return err
}

func (r *TermHandler) SendMessageToWebSocket(msg dto.Message) error {
	return r.sess.WriteMessage(msg)
}

func SendObData(sessionId, s string) {
	nextSession := session.GlobalSessionManager.GetById(sessionId)
	if nextSession == nil {
		return
	}
	// 有共享时保留最近的输出（新加入者先看到共享开始后的内容）；观察者异步写，不会卡住会话本身
	nextSession.Output(s, []byte(dto.NewMessage(Data, s).ToString()))
}
