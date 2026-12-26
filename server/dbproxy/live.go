// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/dto"
	"next-terminal/server/global/session"
	"next-terminal/server/i18n"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/gorilla/websocket"
)

const (
	SourceWeb    = "web"
	SourceNative = "native"
)

// Live 一个数据库会话（网页客户端或原生客户端的一条连接）。
// 建立后登记到全局会话管理器：在线会话、实时监控、强制断开、空闲超时与授权失效断开都沿用 SSH 会话的机制。
type Live struct {
	Session model.Session // 已解密
	Source  string
	Target  *Target

	guard    *Guard
	ns       *session.Session
	mu       sync.Mutex
	database string
	seq      atomic.Int64
	ended    atomic.Bool
	pending  sync.WaitGroup // 还没写入数据库的审计记录
	ctx      context.Context
	cancel   context.CancelFunc
	// binding 原生客户端会话的令牌绑定（网页客户端为空）
	binding tokenBinding
}

// prepare 加载命令过滤器并打开上游地址（经网关时建隧道）。失败时调用方负责 FailUnused。
func prepare(s model.Session, source string) (*Live, error) {
	guard, err := LoadGuard(s.CommandFilterId)
	if err != nil {
		return nil, err
	}
	t, err := openTarget(&s)
	if err != nil {
		return nil, err
	}
	l := &Live{Session: s, Source: source, Target: t, guard: guard, database: t.Database}
	l.ctx, l.cancel = context.WithCancel(context.Background())
	return l, nil
}

// register 把会话标为已连接并登记到会话管理器。ws 为网页客户端的 WebSocket（原生客户端为 nil）；
// closer 在会话被关闭（含强制断开）时调用，负责断开客户端与上游连接，必须可以重复调用。
func (l *Live) register(ws *websocket.Conn, closer func()) error {
	patch := model.Session{
		ConnectionId:  l.Session.ID,
		Status:        nt.Connected,
		ConnectedTime: common.NowJsonTime(),
	}
	marked, err := repository.SessionRepository.MarkConnected(orgctx.Background(), l.Session.ID, &patch)
	if err != nil {
		return fmt.Errorf("保存会话状态失败：%w", err)
	}
	if !marked {
		return fmt.Errorf("会话已取消")
	}
	l.ns = &session.Session{
		ID:        l.Session.ID,
		Protocol:  l.Session.Protocol,
		Mode:      l.Session.Mode,
		WebSocket: ws,
		Observer:  session.NewObserver(l.Session.ID),
		Closer: func() {
			l.cancel()
			if !l.ended.Load() {
				// 不是会话自己结束，而是被强制断开、授权失效或空闲超时：同时作废该用户在这个资产上签发的客户端令牌
				tokens.Revoke(l.Session.Creator, l.Session.AssetId)
			}
			closer()
			l.Target.Close()
		},
	}
	session.GlobalSessionManager.Add(l.ns)
	if l.binding.userId != "" {
		tokens.track(l.Session.ID, l.binding)
	}
	service.SessionService.NoteAssetAccess(l.Session.AssetId)
	return nil
}

// End 结束会话（可重复调用）：写入断开原因、清除会话里的凭证，并断开客户端与上游连接
func (l *Live) End(code int, reason string) {
	if !l.ended.CompareAndSwap(false, true) {
		return
	}
	tokens.untrack(l.Session.ID)
	l.cancel()
	// 先等本会话的审计记录写完：SQLite（共享缓存）下并发的写事务会直接失败，写入失败要靠重试
	waitTimeout(&l.pending, 5*time.Second)
	// 写入失败时 DisDBSess 自己重试并记日志，仍失败的由定时任务改为断开（MarkOrphanedSessions）
	service.SessionService.CloseSessionById(l.Session.ID, code, reason)
	l.Target.Close()
}

func waitTimeout(wg *sync.WaitGroup, d time.Duration) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(d):
	}
}

// Alive 会话是否仍在会话管理器中（被强制断开后为 false）
func (l *Live) Alive() bool {
	return !l.ended.Load() && session.GlobalSessionManager.GetById(l.Session.ID) != nil
}

func (l *Live) SetDatabase(db string) {
	l.mu.Lock()
	l.database = db
	l.mu.Unlock()
}

func (l *Live) Database() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.database
}

// Check 执行前检查语句。ctx 结束（用户取消、会话断开）时停止等待复核；waiting 在复核工单创建后调用（可为空）。
// 放行时按 Verdict.Statement 发送：复核通过时它是审批过的文本，可能与提交的不同
func (l *Live) Check(ctx context.Context, stmt string, waiting func(ticketId, statement string)) Verdict {
	d, ok := l.decide(stmt)
	if !ok {
		return l.finish(Verdict{Blocked: true, Action: d.Action, Message: errPrepareReview.Error(), Statement: stmt})
	}
	return l.finish(resolve(l.guard, d, l.actionContext(ctx, stmt, waiting)))
}

// CheckPrepare 协议层预备语句（MySQL COM_STMT_PREPARE、PostgreSQL Parse）的检查，见 resolvePrepare。
// 返回的 Verdict.Deferred 为 true 时，每次执行都要调用 CheckExecute
func (l *Live) CheckPrepare(stmt string) Verdict {
	d, ok := l.decide(stmt)
	if !ok {
		return l.finish(Verdict{Blocked: true, Action: d.Action, Message: errPrepareReview.Error(), Statement: stmt})
	}
	return l.finish(resolvePrepare(l.guard, d, l.actionContext(context.Background(), stmt, nil)))
}

// CheckExecute 预备语句的一次执行（prepared.Deferred 为 true 时）：带这次的参数复核或告警，见 resolveExecute
func (l *Live) CheckExecute(ctx context.Context, prepared Verdict, params string, waiting func(ticketId, statement string)) Verdict {
	return l.finish(resolveExecute(prepared, params, l.actionContext(ctx, prepared.Statement, waiting)))
}

// decide 过滤结果。SQL 的 PREPARE（PostgreSQL PREPARE … AS、MySQL PREPARE … FROM '文本'）预备的语句同样检查；
// 预备的语句命中复核规则时返回 false：之后文本形式的 EXECUTE 无法对应到审批过的内容，直接拦截
func (l *Live) decide(stmt string) (Decision, bool) {
	if l.ns != nil {
		l.ns.Touch()
	}
	protocol := l.Session.Protocol
	d := l.guard.Check(protocol, stmt)
	if !l.guard.Active() || protocol == nt.Redis {
		return d, true
	}
	if w := leadingWords(Normalize(protocol, stmt), 1); len(w) == 0 || w[0] != "PREPARE" {
		return d, true
	}
	for _, body := range sqlPrepareBodies(stmt) {
		d = stricter(d, l.guard.Check(protocol, body))
	}
	return d, d.Action != model.CommandRuleReview
}

func (l *Live) actionContext(ctx context.Context, stmt string, waiting func(ticketId, statement string)) ActionContext {
	return ActionContext{
		Ctx:       ctx,
		SessionId: l.Session.ID,
		UserId:    l.Session.Creator,
		AssetId:   l.Session.AssetId,
		Protocol:  l.Session.Protocol,
		Statement: stmt,
		Waiting:   waiting,
	}
}

func (l *Live) finish(v Verdict) Verdict {
	if v.Blocked && v.Message == "" {
		v.Message = BlockedMessage
	}
	return v
}

// Context 会话的上下文：会话结束（断开、强制断开）时取消，用于停止等待复核
func (l *Live) Context() context.Context {
	return l.ctx
}

// BlockedMessage 语句被命令过滤规则拦截时返回给客户端的提示
const BlockedMessage = "语句已被拦截（命中命令过滤规则）"

// Exec 一条语句的审计信息
type Exec struct {
	Statement string
	Action    string
	Blocked   bool
	Rows      int64
	Duration  time.Duration
	Error     string
	// Review 复核结果（命中复核规则时）
	Review string
}

// Record 写入审计记录，并推送给正在监控该会话的管理员
func (l *Live) Record(e Exec) {
	stmt, truncated, digest := auditText(e.Statement)
	errText, _ := truncateBytes(sanitizeUTF8(e.Error), 990)
	item := &model.DbStatement{
		ID:         utils.UUID(),
		OrgId:      l.Session.OrgId,
		SessionId:  l.Session.ID,
		UserId:     l.Session.Creator,
		AssetId:    l.Session.AssetId,
		AccountId:  l.Session.AccountId,
		Username:   l.Session.Username,
		Protocol:   l.Session.Protocol,
		Source:     l.Source,
		Database:   l.Database(),
		Statement:  stmt,
		Truncated:  truncated,
		Digest:     digest,
		Action:     e.Action,
		Blocked:    e.Blocked,
		Review:     e.Review,
		Rows:       e.Rows,
		DurationMs: e.Duration.Milliseconds(),
		Error:      errText,
		Seq:        l.seq.Add(1),
		Created:    common.NowJsonTime(),
	}
	l.pending.Add(1)
	enqueueAudit(auditJob{item: item, done: l.pending.Done})
	l.broadcast(item)
}

// broadcast 以终端文本推送给监控者（复用 SSH 会话的只读监控通道 /sessions/:id/ssh-monitor）
func (l *Live) broadcast(item *model.DbStatement) {
	if l.ns == nil || l.ns.Observer == nil {
		return
	}
	var b strings.Builder
	b.WriteString("\x1b[90m" + item.Created.Format("15:04:05") + "\x1b[0m ")
	prompt := item.Username
	if item.Database != "" {
		prompt += "@" + item.Database
	}
	b.WriteString("\x1b[36m" + prompt + ">\x1b[0m ")
	text, cut := truncateBytes(item.Statement, 4000)
	b.WriteString(strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n    "))
	if cut || item.Truncated {
		b.WriteString(" …")
	}
	b.WriteString("\r\n    ")
	switch {
	case item.Blocked:
		b.WriteString("\x1b[1;31m" + i18n.T("已拦截") + "\x1b[0m")
	case item.Error != "":
		b.WriteString("\x1b[31m" + i18n.T("错误") + ": " + strings.ReplaceAll(item.Error, "\n", " ") + "\x1b[0m")
	case item.Rows >= 0:
		b.WriteString("\x1b[32m" + i18n.Tf("%d 行", item.Rows) + "\x1b[0m")
	default:
		b.WriteString("\x1b[32mOK\x1b[0m")
	}
	b.WriteString(fmt.Sprintf(" \x1b[90m%d ms\x1b[0m\r\n", item.DurationMs))
	msg := dto.NewMessage(2, b.String())
	l.ns.Observer.Range(func(_ string, ob *session.Session) {
		_ = ob.WriteMessage(msg)
	})
}

// 审计记录按产生顺序由一个协程写入数据库，不阻塞语句执行；积压过多时改为同步写入
type auditJob struct {
	item *model.DbStatement
	done func()
}

var auditQueue = make(chan auditJob, 4096)

func init() {
	go func() {
		for job := range auditQueue {
			saveAudit(job)
		}
	}()
}

func enqueueAudit(job auditJob) {
	select {
	case auditQueue <- job:
	default:
		saveAudit(job)
	}
}

func saveAudit(job auditJob) {
	defer job.done()
	item := job.item
	// item.OrgId 取自会话（Record）
	if err := repository.DbStatementRepository.Create(orgctx.Background(), item); err != nil {
		log.Error("保存 SQL 审计记录失败", log.String("会话ID", item.SessionId), log.NamedError("err", err))
	}
}

// auditText 审计记录保存的语句：超长时保留开头与结尾（按字节截断，不切开字符），另返回全文的 SHA-256
func auditText(stmt string) (text string, truncated bool, digest string) {
	sum := sha256.Sum256([]byte(stmt))
	digest = hex.EncodeToString(sum[:])
	stmt = sanitizeUTF8(stmt)
	if len(stmt) <= auditHeadBytes+auditTailBytes {
		return stmt, false, digest
	}
	head, _ := truncateBytes(stmt, auditHeadBytes)
	tail := tailBytes(stmt, auditTailBytes)
	omitted := len(stmt) - len(head) - len(tail)
	return head + fmt.Sprintf("\n/* … 省略 %d 字节 … */\n", omitted) + tail, true, digest
}
