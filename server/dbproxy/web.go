// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"bytes"
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"next-terminal/server/api"
	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/global/session"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"

	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v4"
)

// WebSocket 消息：首字符为类型，其余为内容（与 SSH 终端一致，强制断开时服务端写入 "0" + 原因）
const (
	msgClosed    = '0'
	msgConnected = '1'
	msgPing      = '4'
	msgReply     = '7'
)

// maxResponseBytes 一次回复里结果集的大致字节上限，超出时截断行
const maxResponseBytes = 16 << 20

// CreateSessionEndpoint 新建网页客户端会话：POST /worker/db/sessions?assetId=&accountId=
func CreateSessionEndpoint(c echo.Context) error {
	user, ok := api.GetCurrentAccount(c)
	if !ok {
		return api.Fail(c, 401, "您的登录信息已失效，请重新登录后再试。")
	}
	assetId := c.QueryParam("assetId")
	asset, err := repository.AssetRepository.FindById(api.Ctx(c), assetId)
	if err != nil {
		return errors.New("资产不存在")
	}
	if !nt.IsDatabase(asset.Protocol) {
		return errors.New("该资产不是数据库")
	}
	s, err := service.SessionService.Create(api.Ctx(c), c.RealIP(), assetId, c.QueryParam("accountId"), nt.DbMode, user)
	if err != nil {
		return err
	}
	return api.Success(c, maps.Map{
		"id":       s.ID,
		"protocol": s.Protocol,
		"export":   s.Download == "1",
		"copy":     s.Copy == "1",
	})
}

// wsRequest 浏览器发来的请求
type wsRequest struct {
	ID       int64  `json:"id"`
	Op       string `json:"op"`
	SQL      string `json:"sql"`
	MaxRows  int    `json:"maxRows"`
	Timeout  int    `json:"timeout"`
	Database string `json:"database"`
	Index    int    `json:"index"`
	BrowseRequest
}

type wsReply struct {
	ID       int64     `json:"id"`
	Error    string    `json:"error,omitempty"`
	Results  []*Result `json:"results,omitempty"`
	Entries  []Entry   `json:"entries,omitempty"`
	Database string    `json:"database,omitempty"`
	CSV      string    `json:"csv,omitempty"`
}

// webConn 一个网页客户端会话
type webConn struct {
	live   *Live
	client Client
	export bool

	run     sync.Mutex   // 上游连接同一时间只执行一个请求，其余排队
	mu      sync.Mutex   // 保护 busy、cancel、last
	busy    bool         // 有语句在执行（执行中不接受新的 exec）
	queued  atomic.Int32 // 排队中的请求数
	cancel  context.CancelFunc
	last    []*Result
	closing sync.Once
	closed  bool // 已关闭上游连接（受 run 保护）
}

// SessionWebSocketEndpoint 网页客户端：GET /worker/db/sessions/:id/ws
func SessionWebSocketEndpoint(c echo.Context) error {
	ws, err := api.UpGrader.Upgrade(c.Response().Writer, c.Request(), nil)
	if err != nil {
		return err
	}
	defer func() { _ = ws.Close() }()
	ws.SetReadLimit(MaxStatementBytes + 4096)
	closeWith := func(reason string) error {
		return ws.WriteMessage(websocket.TextMessage, []byte(string(msgClosed)+reason))
	}

	user, ok := api.GetCurrentAccount(c)
	if !ok {
		return closeWith("您的登录信息已失效，请重新登录后再试。")
	}
	sessionId := c.Param("id")
	release, ok := api.ReserveTunnel(sessionId)
	if !ok {
		return closeWith("会话已被占用")
	}
	defer release()
	s, err := service.SessionService.FindByIdAndDecrypt(orgctx.Background(), sessionId)
	if err != nil {
		return closeWith("会话不存在")
	}
	if s.Creator != user.ID {
		return closeWith("您没有权限访问此会话")
	}
	if s.Mode != nt.DbMode || s.Status != nt.NoConnect || session.GlobalSessionManager.GetById(sessionId) != nil {
		return closeWith("会话已被占用")
	}

	live := false
	failReason := "连接未完成"
	defer func() {
		if !live {
			service.SessionService.FailUnused(sessionId, api.NewTunnelError, failReason)
		}
	}()
	l, err := prepare(s, SourceWeb)
	if err != nil {
		failReason = err.Error()
		return closeWith(failReason)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	client, err := openClient(ctx, l.Target)
	cancel()
	if err != nil {
		l.Target.Close()
		failReason = "连接数据库失败：" + err.Error()
		return closeWith(failReason)
	}
	wc := &webConn{live: l, client: client, export: s.Download == "1"}
	if err := l.register(ws, wc.close); err != nil {
		wc.close()
		failReason = err.Error()
		return closeWith(failReason)
	}
	live = true

	info, _ := json.Marshal(maps.Map{
		"protocol":   s.Protocol,
		"database":   client.Database(),
		"version":    client.ServerVersion(),
		"username":   s.Username,
		"maxRows":    DefaultMaxRows,
		"maxRowsMax": MaxRowsLimit,
		"timeout":    DefaultTimeoutSec,
		"timeoutMax": MaxTimeoutSec,
		"export":     wc.export,
	})
	if err := l.ns.WriteString(string(msgConnected) + string(info)); err != nil {
		l.End(api.TunnelClosed, "通知浏览器失败")
		return nil
	}

	for {
		_, message, err := ws.ReadMessage()
		if err != nil {
			wc.cancelRunning()
			l.End(api.Normal, "用户正常退出")
			return nil
		}
		if len(message) == 0 {
			continue
		}
		switch message[0] {
		case msgPing:
			l.ns.Touch()
			_ = l.ns.WriteString(string(msgPing))
		case msgReply:
			var req wsRequest
			if err := json.Unmarshal(message[1:], &req); err != nil {
				continue
			}
			wc.handle(req)
		}
	}
}

// close 取消正在执行的请求，等它退出后再关闭上游连接（驱动的连接不能在执行中被另一个协程关闭）。
// 由会话管理器在强制断开时调用，不能阻塞，等待放在新协程里。
func (w *webConn) close() {
	w.closing.Do(func() {
		w.cancelRunning()
		go func() {
			w.run.Lock()
			defer w.run.Unlock()
			w.closed = true
			_ = w.client.Close()
		}()
	})
}

func (w *webConn) cancelRunning() {
	w.mu.Lock()
	if w.cancel != nil {
		w.cancel()
	}
	w.mu.Unlock()
}

func (w *webConn) reply(r wsReply) {
	b, err := json.Marshal(r)
	if err != nil {
		b, _ = json.Marshal(wsReply{ID: r.ID, Error: err.Error()})
	}
	_ = w.live.ns.WriteString(string(msgReply) + string(b))
}

func (w *webConn) handle(req wsRequest) {
	if req.Op == "cancel" {
		w.cancelRunning()
		return
	}
	w.mu.Lock()
	if req.Op == "exec" && w.busy {
		w.mu.Unlock()
		w.reply(wsReply{ID: req.ID, Error: "上一条语句仍在执行，请等待完成或取消"})
		return
	}
	if w.queued.Add(1) > maxQueuedRequests {
		w.queued.Add(-1)
		w.mu.Unlock()
		w.reply(wsReply{ID: req.ID, Error: "请求过多，请稍后再试"})
		return
	}
	if req.Op == "exec" {
		w.busy = true
	}
	w.mu.Unlock()
	timeout := clamp(req.Timeout, DefaultTimeoutSec, 1, MaxTimeoutSec)

	go func() {
		// 结构浏览等请求与语句共用一条上游连接，按到达顺序排队执行
		w.run.Lock()
		defer w.run.Unlock()
		if w.closed {
			w.mu.Lock()
			w.queued.Add(-1)
			if req.Op == "exec" {
				w.busy = false
			}
			w.mu.Unlock()
			w.reply(wsReply{ID: req.ID, Error: "会话已关闭"})
			return
		}
		// base 在用户取消或会话关闭时结束（来自会话的 context：关闭过程中排到的请求不会再发起复核或执行）。
		// 等待复核不受执行超时限制，执行时再加超时
		base, cancel := context.WithCancel(w.live.Context())
		limit := time.Duration(timeout) * time.Second
		w.mu.Lock()
		w.cancel = cancel
		w.mu.Unlock()
		defer func() {
			cancel()
			w.mu.Lock()
			w.cancel = nil
			w.queued.Add(-1)
			if req.Op == "exec" {
				w.busy = false
			}
			w.mu.Unlock()
			if r := recover(); r != nil {
				log.Error("数据库会话请求处理异常", log.Any("err", r))
				w.reply(wsReply{ID: req.ID, Error: fmt.Sprint(r)})
			}
		}()
		w.live.ns.Touch()
		switch req.Op {
		case "exec":
			w.reply(w.exec(base, limit, req))
		case "browse":
			ctx, cancelTimeout := context.WithTimeout(base, limit)
			defer cancelTimeout()
			entries, err := w.client.Browse(ctx, req.BrowseRequest)
			r := wsReply{ID: req.ID, Entries: entries}
			if err != nil {
				r.Error = timeoutMessage(ctx, err)
			}
			w.reply(r)
		case "use":
			w.reply(w.use(base, limit, req))
		case "export":
			w.reply(w.exportCSV(req))
		default:
			w.reply(wsReply{ID: req.ID, Error: "不支持的操作"})
		}
	}()
}

// maxQueuedRequests 一个会话里同时排队的请求上限
const maxQueuedRequests = 32

func clamp(v, def, lo, hi int) int {
	if v == 0 {
		v = def
	}
	return max(lo, min(hi, v))
}

// statements 把编辑器内容拆成语句：SQL 按分号，Redis 每行一条命令
func statements(protocol, text string) []string {
	if protocol != nt.Redis {
		return SplitStatements(protocol, text)
	}
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

const maxStatementsPerRun = 100

// exec 依次检查、执行语句。base 结束（取消、会话关闭）时停止；limit 是执行语句的总时长，不含等待复核的时间
func (w *webConn) exec(base context.Context, limit time.Duration, req wsRequest) wsReply {
	r := wsReply{ID: req.ID}
	if len(req.SQL) > MaxStatementBytes {
		r.Error = fmt.Sprintf("语句过长（上限 %d KB）", MaxStatementBytes>>10)
		return r
	}
	l := w.live
	list := statements(l.Session.Protocol, req.SQL)
	if len(list) == 0 {
		r.Error = "请输入要执行的语句"
		return r
	}
	if len(list) > maxStatementsPerRun {
		r.Error = fmt.Sprintf("一次最多执行 %d 条语句", maxStatementsPerRun)
		return r
	}
	maxRows := clamp(req.MaxRows, DefaultMaxRows, 1, MaxRowsLimit)
	budget := maxResponseBytes
	for _, text := range list {
		if !l.Alive() {
			break
		}
		// Redis 先按 redis-cli 的规则拆成参数，检查与审计都用拆分后的命令（与原生代理一致），执行的也是同一组参数
		stmt := text
		var args []string
		if l.Session.Protocol == nt.Redis {
			var err error
			if args, err = SplitRedisArgs(text); err != nil || len(args) == 0 {
				msg := "请输入命令"
				if err != nil {
					msg = err.Error()
				}
				r.Results = append(r.Results, &Result{Statement: text, Kind: "error", Error: msg, Affected: -1})
				break
			}
			stmt = redisStatement(toBytes(args))
		}
		v := l.Check(base, stmt, w.reviewing(req.ID))
		if v.Blocked {
			if rc, ok := w.client.(*redisClient); ok {
				rc.Denied()
			}
			l.Record(Exec{Statement: stmt, Action: v.Action, Blocked: true, Rows: -1, Error: v.Message, Review: v.Review})
			r.Results = append(r.Results, &Result{Statement: text, Kind: "blocked", Error: v.Message, Affected: -1})
			break
		}
		if l.Session.Protocol != nt.Redis {
			// 复核通过时执行审批过的文本（Redis 执行的仍是同一组参数）
			stmt = v.Statement
		}
		if base.Err() != nil {
			// 复核期间取消或会话已关闭：不再执行
			if rc, ok := w.client.(*redisClient); ok {
				rc.Denied()
			}
			l.Record(Exec{Statement: stmt, Action: v.Action, Blocked: true, Rows: -1, Error: reviewMessage(model.TicketCanceled), Review: model.TicketCanceled})
			r.Results = append(r.Results, &Result{Statement: text, Kind: "blocked", Error: reviewMessage(model.TicketCanceled), Affected: -1})
			break
		}
		if limit <= 0 {
			r.Results = append(r.Results, &Result{Statement: text, Kind: "error", Error: "执行超时", Affected: -1})
			break
		}
		lim := Limits{MaxRows: maxRows, MaxBytes: max(budget, 0)}
		ctx, cancel := context.WithTimeout(base, limit)
		start := time.Now()
		var res *Result
		var err error
		if rc, ok := w.client.(*redisClient); ok {
			res, err = rc.ExecArgs(ctx, text, args, lim)
		} else {
			res, err = w.client.Exec(ctx, stmt, lim)
		}
		dur := time.Since(start)
		limit -= dur
		if err != nil {
			res = &Result{Statement: text, Kind: "error", Error: "数据库连接异常：" + timeoutMessage(ctx, err), Affected: -1}
		}
		stopped := ctx.Err() != nil
		cancel()
		res.DurationMs = dur.Milliseconds()
		budget -= resultBytes(res)
		l.SetDatabase(w.client.Database())
		l.Record(Exec{Statement: stmt, Action: v.Action, Review: v.Review, Rows: res.rowCount(), Duration: dur, Error: res.Error})
		r.Results = append(r.Results, res)
		if res.Kind == "error" || stopped {
			break
		}
	}
	r.Database = w.client.Database()
	w.mu.Lock()
	w.last = r.Results
	w.mu.Unlock()
	return r
}

// resultBytes 结果的大致字节数（与 rowBudget 的计法一致）
func resultBytes(res *Result) int {
	n := len(res.Reply) + len(res.Error)
	for _, row := range res.Rows {
		n += 16
		for _, v := range row {
			if s, ok := v.(string); ok {
				n += len(s) + 8
			} else {
				n += 6
			}
		}
	}
	return n
}

func toBytes(args []string) [][]byte {
	out := make([][]byte, len(args))
	for i, a := range args {
		out[i] = []byte(a)
	}
	return out
}

func (w *webConn) use(base context.Context, limit time.Duration, req wsRequest) wsReply {
	r := wsReply{ID: req.ID}
	l := w.live
	// 检查与审批用的是实际执行的写法（MySQL 的 USE 与客户端一致加反引号）
	var stmt string
	switch l.Session.Protocol {
	case nt.Redis:
		stmt = "SELECT " + req.Database
	case nt.MySQL:
		stmt = "USE " + quoteMySQLIdent(req.Database)
	default:
		stmt = "USE " + `"` + strings.ReplaceAll(req.Database, `"`, `""`) + `"`
	}
	v := l.Check(base, stmt, w.reviewing(req.ID))
	if !v.Blocked && base.Err() != nil {
		v = Verdict{Blocked: true, Action: v.Action, Message: reviewMessage(model.TicketCanceled), Review: model.TicketCanceled}
	}
	if v.Blocked {
		l.Record(Exec{Statement: stmt, Action: v.Action, Blocked: true, Rows: -1, Error: v.Message, Review: v.Review})
		r.Error = v.Message
		return r
	}
	// 执行超时从复核结束后开始计算
	ctx, cancel := context.WithTimeout(base, limit)
	defer cancel()
	start := time.Now()
	err := w.client.Use(ctx, req.Database)
	e := Exec{Statement: stmt, Action: v.Action, Review: v.Review, Rows: -1, Duration: time.Since(start)}
	if err != nil {
		e.Error = timeoutMessage(ctx, err)
		r.Error = e.Error
	}
	l.SetDatabase(w.client.Database())
	l.Record(e)
	r.Database = w.client.Database()
	return r
}

// exportCSV 导出最近一次执行的某个结果集。需要授权策略允许下载（导出），导出本身也记入审计
func (w *webConn) exportCSV(req wsRequest) wsReply {
	r := wsReply{ID: req.ID}
	if !w.export {
		r.Error = "授权策略不允许导出"
		return r
	}
	w.mu.Lock()
	var res *Result
	if req.Index >= 0 && req.Index < len(w.last) {
		res = w.last[req.Index]
	}
	w.mu.Unlock()
	if res == nil || res.Kind != "rows" {
		r.Error = "没有可导出的结果"
		return r
	}
	var buf bytes.Buffer
	buf.WriteString("\uFEFF") // Excel 按 UTF-8 打开
	cw := csv.NewWriter(&buf)
	header := make([]string, len(res.Columns))
	for i, col := range res.Columns {
		header[i] = csvSafe(col.Name) // 列名也可由语句控制（SELECT 1 AS "=cmd"）
	}
	_ = cw.Write(header)
	for _, row := range res.Rows {
		rec := make([]string, len(row))
		for i, v := range row {
			if v == nil {
				continue
			}
			rec[i] = csvSafe(fmt.Sprint(v))
		}
		_ = cw.Write(rec)
	}
	cw.Flush()
	r.CSV = buf.String()
	w.live.Record(Exec{Statement: "-- export csv\n" + res.Statement, Action: "export", Rows: int64(len(res.Rows))})
	return r
}

// csvSafe 以 = + - @ 开头的内容（数字除外）在表格软件里会被当作公式执行，前面加单引号
func csvSafe(s string) string {
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return s
	}
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// StatementPagingEndpoint SQL 审计列表：GET /db-statements/paging
func StatementPagingEndpoint(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	items, total, err := repository.DbStatementRepository.Find(api.Ctx(c), repository.DbStatementQuery{
		PageIndex: pageIndex,
		PageSize:  pageSize,
		SessionId: cmp.Or(c.Param("id"), c.QueryParam("sessionId")),
		UserId:    c.QueryParam("userId"),
		AssetId:   c.QueryParam("assetId"),
		Protocol:  c.QueryParam("protocol"),
		Keyword:   c.QueryParam("keyword"),
		Status:    c.QueryParam("status"),
		Order:     c.QueryParam("order"),
	})
	if err != nil {
		return err
	}
	return api.Success(c, maps.Map{"total": total, "items": items})
}

// msgReview 语句等待复核：{id, ticketId, statement}，之后仍以 msgReply 回复该请求的结果
const msgReview = '8'

// reviewing 返回复核工单创建后通知浏览器的函数：浏览器显示「等待审批」与提交复核的文本，可以取消
func (w *webConn) reviewing(id int64) func(ticketId, statement string) {
	return func(ticketId, statement string) {
		b, _ := json.Marshal(maps.Map{"id": id, "ticketId": ticketId, "statement": statement})
		_ = w.live.ns.WriteString(string(msgReview) + string(b))
	}
}
