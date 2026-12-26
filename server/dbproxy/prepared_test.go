// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"next-terminal/server/common/nt"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

// ---------------------------------------------------------------- H1：等待期间监视客户端

func TestWatchClientPipelinedThenClose(t *testing.T) {
	// 客户端先发来后续请求（缓冲里有数据）再断开：仍要发现断开
	a, b := net.Pipe()
	canceled := make(chan struct{})
	r := bufio.NewReader(a)
	stop := watchClient(a, r, func() { close(canceled) })
	go func() {
		_, _ = b.Write([]byte("pipelined Bind/Execute/Sync"))
		_ = b.Close()
	}()
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("close after pipelined data not detected")
	}
	if stop() {
		t.Fatal("not a flood")
	}

	// 数据一直在来但没有断开：不取消，结束后缓冲里的数据照常可读
	a, b = net.Pipe()
	defer a.Close()
	defer b.Close()
	r = bufio.NewReader(a)
	stop = watchClient(a, r, func() { t.Error("must not cancel") })
	go func() { _, _ = b.Write([]byte("next")) }()
	time.Sleep(50 * time.Millisecond)
	stop()
	buf := make([]byte, 4)
	if _, err := r.Read(buf); err != nil || string(buf) != "next" {
		t.Fatalf("read after stop: %q %v", buf, err)
	}
}

func TestWatchClientFlood(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	canceled := make(chan struct{})
	r := bufio.NewReaderSize(a, 16)
	stop := watchClient(a, r, func() { close(canceled) })
	go func() { _, _ = b.Write(bytes.Repeat([]byte("x"), 64)) }()
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("full buffer not detected")
	}
	if !stop() {
		t.Fatal("flood not reported")
	}
}

// 客户端发来后续请求后断开，之后审批才通过：语句不执行，工单标为已通过未执行
func TestNativeCheckPipelineDisconnectThenApprove(t *testing.T) {
	calls, _ := stubReview(t, true, "late")
	l := testLive(reviewGuard(t))
	a, b := net.Pipe()
	defer a.Close()
	waited := make(chan struct{})
	done := make(chan Verdict, 1)
	go func() {
		done <- nativeCheck(l, a, bufio.NewReader(a), "DELETE FROM t", func() { close(waited) })
	}()
	<-waited
	go func() {
		_, _ = b.Write([]byte{1, 0, 0, 0, 0x01}) // COM_QUIT
		_ = b.Close()
	}()
	select {
	case v := <-done:
		if !v.Blocked || v.Review != model.TicketCanceled {
			t.Fatalf("verdict %+v", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("disconnect did not stop waiting")
	}
	if len(*calls) != 1 || len(reviewMarks) != 1 || !strings.HasPrefix(reviewMarks[0], "ticket-1: ") {
		t.Fatalf("calls %v marks %v", *calls, reviewMarks)
	}
}

// ---------------------------------------------------------------- 复核通过后的检查

func TestReviewAfterApprovalChecks(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func()
		want string
	}{
		{"authorised", func() { stillAuthorised = func(string) bool { return false } }, "资产授权已失效"},
	} {
		t.Run(c.name, func(t *testing.T) {
			stubReview(t, true, model.TicketApproved)
			c.set()
			v := testLive(reviewGuard(t)).Check(tctx, "DELETE FROM t", nil)
			if !v.Blocked || v.Review != model.TicketCanceled || !strings.Contains(v.Message, c.want) {
				t.Fatalf("verdict %+v", v)
			}
			if len(reviewMarks) != 1 || !strings.Contains(reviewMarks[0], c.want) {
				t.Fatalf("marks %v", reviewMarks)
			}
		})
	}
}

// ---------------------------------------------------------------- L3：不可见字符

func TestReviewStatementInvisible(t *testing.T) {
	for _, s := range []string{"DELETE FROM t", "DELETE FROM tㅤ", "DELETE FROM t", "DELETE　FROM t"} {
		if _, err := reviewStatement(nt.MySQL, s); err != errReviewInvisible {
			t.Errorf("%q: %v", s, err)
		}
	}
	// 引号里的保留原样（审批界面转义显示）
	if text, err := reviewStatement(nt.MySQL, "DELETE FROM t WHERE a = 'x y'"); err != nil || !strings.Contains(text, "x y") {
		t.Fatalf("%q %v", text, err)
	}
}

// ---------------------------------------------------------------- SQL 的 PREPARE

func TestSQLPrepareOfReviewedStatementDenied(t *testing.T) {
	calls, _ := stubReview(t, true, model.TicketApproved)
	l := testLive(reviewGuard(t))
	for _, s := range []string{
		"PREPARE s FROM 'DELETE FROM t WHERE id = ?'",
		`PREPARE s FROM 'DELETE\ FROM t'`,
		"prepare s from \"delete from t\"",
	} {
		if v := l.Check(tctx, s, nil); !v.Blocked || v.Message != errPrepareReview.Error() {
			t.Errorf("%q: %+v", s, v)
		}
	}
	pg := testLive(reviewGuard(t))
	pg.Session.Protocol = nt.PostgreSQL
	if v := pg.Check(tctx, "PREPARE s(int) AS DELETE FROM t WHERE id = $1", nil); !v.Blocked || v.Message != errPrepareReview.Error() {
		t.Errorf("pg: %+v", v)
	}
	if v := l.Check(tctx, "PREPARE s FROM 'SELECT 1'", nil); v.Blocked {
		t.Errorf("plain prepare: %+v", v)
	}
	if len(*calls) != 0 {
		t.Fatalf("no ticket expected: %v", *calls)
	}
}

// ---------------------------------------------------------------- 参数的显示

func TestParamText(t *testing.T) {
	if got := paramText([]byte("it's")); got != "'it''s'" {
		t.Error(got)
	}
	if got := paramText([]byte{0xff, 0x00}); got != "x'ff00'" {
		t.Error(got)
	}
	if got := paramText([]byte("a b")); got != "x'61c2a062'" {
		t.Error(got) // 不可见字符按十六进制显示
	}
	if got := paramText(bytes.Repeat([]byte("a"), 300)); !strings.HasSuffix(got, "'…（共 300 字节）") || strings.Count(got, "a") != paramMaxBytes {
		t.Error(got)
	}
}

// mysqlExecute 构造 COM_STMT_EXECUTE：参数依次为 LONGLONG、VAR_STRING、NULL
func mysqlExecute(id uint32, bind bool, n int64, s string) []byte {
	b := []byte{comStmtExecute}
	b = binary.LittleEndian.AppendUint32(b, id)
	b = append(b, 0, 1, 0, 0, 0) // flags、iteration count
	b = append(b, 0x04)          // NULL 位图：第 3 个
	if bind {
		b = append(b, 1, 0x08, 0, 0xfd, 0, 0x06, 0)
	} else {
		b = append(b, 0)
	}
	b = binary.LittleEndian.AppendUint64(b, uint64(n))
	b = append(b, byte(len(s)))
	return append(b, s...)
}

func TestMySQLExecuteParams(t *testing.T) {
	got, types, err := mysqlExecuteParams(mysqlExecute(1, true, 42, "bob"), 3, nil, nil)
	if err != nil || got != "参数：?1 = 42, ?2 = 'bob', ?3 = NULL" {
		t.Fatalf("%q %v", got, err)
	}
	// 没有重新绑定类型时沿用上次的
	if got, _, err = mysqlExecuteParams(mysqlExecute(1, false, -7, "x'"), 3, types, nil); err != nil || got != "参数：?1 = -7, ?2 = 'x''', ?3 = NULL" {
		t.Fatalf("%q %v", got, err)
	}
	if _, _, err = mysqlExecuteParams(mysqlExecute(1, false, 1, "a"), 3, nil, nil); err != errParamFormat {
		t.Fatalf("no types: %v", err)
	}
	if _, _, err = mysqlExecuteParams(mysqlExecute(1, true, 1, "a"), 3, nil, map[uint16]bool{1: true}); err != errParamLongData {
		t.Fatalf("long data: %v", err)
	}
	if _, _, err = mysqlExecuteParams(mysqlExecute(1, true, 1, "abc")[:20], 3, nil, nil); err != errParamFormat {
		t.Fatalf("truncated: %v", err)
	}
}

// pgBind Bind 消息里语句名之后的部分：$1 二进制 int4，$2 文本，$3 NULL
func pgBind(n int32, s string) []byte {
	b := []byte{0, 3, 0, 1, 0, 0, 0, 0, 0, 3}
	b = binary.BigEndian.AppendUint32(b, 4)
	b = binary.BigEndian.AppendUint32(b, uint32(n))
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	b = append(b, s...)
	b = binary.BigEndian.AppendUint32(b, 0xffffffff)
	return append(b, 0, 0)
}

func TestPgBindParams(t *testing.T) {
	got, err := pgBindParams(pgBind(42, "bob"), []uint32{23, 25})
	if err != nil || got != "参数：$1 = 42, $2 = 'bob', $3 = NULL" {
		t.Fatalf("%q %v", got, err)
	}
	// 类型未知的二进制值显示十六进制
	if got, err = pgBindParams(pgBind(1, "x"), nil); err != nil || got != "参数：$1 = x'00000001', $2 = 'x', $3 = NULL" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err = pgBindParams(pgBind(1, "x")[:12], nil); err != errParamFormat {
		t.Fatalf("truncated: %v", err)
	}
}

// ---------------------------------------------------------------- 协议层预备语句：每次执行单独复核

func auditRows(t *testing.T, l *Live) []model.DbStatementForPage {
	t.Helper()
	l.pending.Wait()
	rows, _, err := repository.DbStatementRepository.Find(tctx, repository.DbStatementQuery{PageIndex: 1, PageSize: 100, SessionId: l.Session.ID, Order: "asc"})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

type mysqlTest struct {
	r      *mysqlRelay
	up     *bytes.Buffer // 发往上游的
	client net.Conn      // 客户端一侧
}

// newMySQLTest upstream 为上游依次返回的响应
func newMySQLTest(t *testing.T, l *Live, upstream ...[]byte) *mysqlTest {
	t.Helper()
	var resp bytes.Buffer
	for _, p := range upstream {
		_, _ = writePacket(&resp, 1, p)
	}
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	up := &bytes.Buffer{}
	return &mysqlTest{
		r: &mysqlRelay{l: l, client: a, cr: bufio.NewReader(a), cw: bufio.NewWriter(&bytes.Buffer{}),
			ur: bufio.NewReader(&resp), uw: up, stmts: map[uint32]*mysqlStmt{}},
		up:     up,
		client: b,
	}
}

func prepareOK(id uint32, params int) [][]byte {
	p := []byte{0}
	p = binary.LittleEndian.AppendUint32(p, id)
	p = append(p, 0, 0, byte(params), 0, 0, 0, 0)
	out := [][]byte{p}
	for i := 0; i < params; i++ {
		out = append(out, []byte("def"))
	}
	return append(out, []byte{0xfe, 0, 0, 2, 0})
}

var mysqlOK = []byte{0, 1, 0, 2, 0, 0, 0}

func TestMySQLPreparedReviewPerExecution(t *testing.T) {
	calls, _ := stubReview(t, true, model.TicketApproved)
	l := testLive(reviewGuard(t))
	l.Session.ID = utils.UUID()
	resp := append(prepareOK(1, 3), mysqlOK, mysqlOK)
	m := newMySQLTest(t, l, resp...)
	if err := m.r.command(append([]byte{comStmtPrepare}, "DELETE FROM t WHERE id = ? AND name = ? AND x = ?"...)); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 0 {
		t.Fatalf("prepare must not create a ticket: %v", *calls)
	}
	for i := 0; i < 2; i++ {
		before := m.up.Len()
		if err := m.r.command(mysqlExecute(1, i == 0, int64(i), "bob")); err != nil {
			t.Fatal(err)
		}
		if m.up.Len() == before {
			t.Fatalf("execution %d not forwarded", i)
		}
	}
	if len(*calls) != 2 || !strings.HasSuffix((*calls)[1].stmt, "\n-- 参数：?1 = 1, ?2 = 'bob', ?3 = NULL") {
		t.Fatalf("one ticket per execution with its parameters: %+v", *calls)
	}
	rows := auditRows(t, l)
	if len(rows) != 2 || rows[0].Review != model.TicketApproved || rows[1].Review != model.TicketApproved || rows[0].Statement == rows[1].Statement {
		t.Fatalf("audit %+v", rows)
	}
}

func TestMySQLPreparedExecutionRejected(t *testing.T) {
	stubReview(t, true, model.TicketRejected)
	l := testLive(reviewGuard(t))
	l.Session.ID = utils.UUID()
	m := newMySQLTest(t, l, prepareOK(7, 3)...)
	if err := m.r.command(append([]byte{comStmtPrepare}, "DELETE FROM t WHERE id = ? AND name = ? AND x = ?"...)); err != nil {
		t.Fatal(err)
	}
	before := m.up.Len()
	if err := m.r.command(mysqlExecute(7, true, 1, "bob")); err != nil {
		t.Fatal(err)
	}
	if m.up.Len() != before {
		t.Fatal("rejected execution forwarded")
	}
	rows := auditRows(t, l)
	if len(rows) != 1 || !rows[0].Blocked || rows[0].Review != model.TicketRejected {
		t.Fatalf("audit %+v", rows)
	}
}

func TestMySQLPreparedAlertPerExecution(t *testing.T) {
	_, alerts := stubReview(t, true, model.TicketApproved)
	l := testLive(reviewGuard(t))
	l.Session.ID = utils.UUID()
	m := newMySQLTest(t, l, append(prepareOK(2, 3), mysqlOK, mysqlOK)...)
	if err := m.r.command(append([]byte{comStmtPrepare}, "UPDATE t SET a = ? WHERE b = ? AND c = ?"...)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := m.r.command(mysqlExecute(2, true, 5, "v")); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		select {
		case s := <-alerts:
			if !strings.Contains(s, "?1 = 5") {
				t.Fatal(s)
			}
		case <-time.After(time.Second):
			t.Fatalf("alert %d missing", i)
		}
	}
}

// 等待复核期间客户端发来后续请求后断开、随后审批通过：不执行
func TestMySQLPreparedPipelineDisconnect(t *testing.T) {
	stubReview(t, true, "late")
	l := testLive(reviewGuard(t))
	l.Session.ID = utils.UUID()
	m := newMySQLTest(t, l, prepareOK(3, 3)...)
	if err := m.r.command(append([]byte{comStmtPrepare}, "DELETE FROM t WHERE id = ? AND name = ? AND x = ?"...)); err != nil {
		t.Fatal(err)
	}
	before := m.up.Len()
	go func() {
		time.Sleep(20 * time.Millisecond)
		_, _ = m.client.Write([]byte{5, 0, 0, 0, comStmtClose, 3, 0, 0, 0})
		_ = m.client.Close()
	}()
	_ = m.r.command(mysqlExecute(3, true, 1, "bob"))
	if m.up.Len() != before {
		t.Fatal("executed after the client left")
	}
	if len(reviewMarks) != 1 {
		t.Fatalf("ticket not marked: %v", reviewMarks)
	}
}

type pgTest struct {
	r *pgRelay
}

func newPgTest(t *testing.T) *pgTest {
	t.Helper()
	l := testLive(reviewGuard(t))
	l.Session.Protocol = nt.PostgreSQL
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return &pgTest{r: &pgRelay{l: l, client: a, cr: bufio.NewReader(a), statements: map[string]pgStatement{}, portals: map[string]pgStatement{}}}
}

func (p *pgTest) parse(name, stmt string, oids ...uint32) (byte, []byte) {
	b := append([]byte(name), 0)
	b = append(b, stmt...)
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(oids)))
	for _, o := range oids {
		b = binary.BigEndian.AppendUint32(b, o)
	}
	return p.r.inspect('P', b)
}

func (p *pgTest) bind(portal, stmt string, n int32, s string) (byte, []byte) {
	b := append([]byte(portal), 0)
	b = append(b, stmt...)
	b = append(b, 0)
	return p.r.inspect('B', append(b, pgBind(n, s)...))
}

func TestPgPreparedReviewPerBind(t *testing.T) {
	calls, _ := stubReview(t, true, model.TicketApproved)
	p := newPgTest(t)
	p.parse("s1", "DELETE FROM t WHERE id = $1 AND name = $2 AND x = $3", 23, 25)
	if len(*calls) != 0 {
		t.Fatal("parse must not create a ticket")
	}
	for i := 0; i < 2; i++ {
		_, body := p.bind("", "s1", int32(i), "bob")
		if !bytes.Contains(body, []byte("s1\x00")) {
			t.Fatalf("approved bind rewritten: %q", body)
		}
		p.r.inspect('E', []byte{0, 0, 0, 0, 0})
	}
	if len(*calls) != 2 || !strings.HasSuffix((*calls)[0].stmt, "\n-- 参数：$1 = 0, $2 = 'bob', $3 = NULL") {
		t.Fatalf("one ticket per execution: %+v", *calls)
	}
	if len(p.r.pending) != 2 || p.r.pending[0].review != model.TicketApproved || p.r.pending[1].review != model.TicketApproved {
		t.Fatalf("pending %+v", p.r.pending)
	}
}

func TestPgPreparedBindRejected(t *testing.T) {
	stubReview(t, true, model.TicketRejected)
	p := newPgTest(t)
	p.parse("", "DELETE FROM t WHERE id = $1 AND name = $2 AND x = $3", 23)
	_, body := p.bind("", "", 1, "bob")
	if !bytes.Contains(body, []byte("[rstb-")) {
		t.Fatalf("rejected bind must fail: %q", body)
	}
	p.r.inspect('E', []byte{0, 0, 0, 0, 0})
	// 只有 Bind 时登记的一条（Execute 被服务端跳过），且记的是这次的结果
	if len(p.r.pending) != 1 || !p.r.pending[0].blocked || p.r.pending[0].review != model.TicketRejected {
		t.Fatalf("pending %+v", p.r.pending)
	}
}

func TestPgSQLExecuteOfDeferredStatementDenied(t *testing.T) {
	calls, _ := stubReview(t, true, model.TicketApproved)
	p := newPgTest(t)
	p.parse("S_1", "DELETE FROM t WHERE id = $1")
	for _, q := range []string{"EXECUTE S_1(5)", "select 1; execute s_1(5)"} {
		_, body := p.r.inspect('Q', append([]byte(q), 0))
		if !bytes.Contains(body, []byte("RAISE EXCEPTION")) {
			t.Errorf("%q not blocked: %q", q, body)
		}
	}
	if _, body := p.r.inspect('Q', append([]byte("EXECUTE other(1)"), 0)); bytes.Contains(body, []byte("RAISE EXCEPTION")) {
		t.Error("unrelated EXECUTE blocked")
	}
	if len(*calls) != 0 {
		t.Fatalf("no ticket expected: %v", *calls)
	}
}

func TestResolveExecuteTooLong(t *testing.T) {
	calls, _ := stubReview(t, true, model.TicketApproved)
	l := testLive(reviewGuard(t))
	pv := l.CheckPrepare("DELETE FROM t WHERE id = ?")
	if !pv.Deferred || pv.Blocked {
		t.Fatalf("prepare %+v", pv)
	}
	v := l.CheckExecute(tctx, pv, strings.Repeat("x", reviewMaxRunes), nil)
	if !v.Blocked || v.Message != errReviewTooLong.Error() || len(*calls) != 0 {
		t.Fatalf("%+v %v", v, *calls)
	}
}

// 文档里写明的规范化效果
func TestReviewNormalizationDocumented(t *testing.T) {
	if text, err := reviewStatement(nt.MySQL, "DELETE /*+ NO_INDEX(t) */ FROM t"); err != nil || text != "DELETE FROM t" {
		t.Errorf("hint: %q %v", text, err)
	}
	if text, err := reviewStatement(nt.MySQL, "DELETE FROM t /*!99999 WHERE 1 = 0 */"); err != nil || !strings.Contains(text, "WHERE 1 = 0") || strings.Contains(text, "/*") {
		t.Errorf("versioned comment: %q %v", text, err)
	}
	if text, err := reviewStatement(nt.PostgreSQL, "DELETE FROM t WHERE a = 'x'\n'y'"); err == nil {
		t.Errorf("string continuation must be blocked: %q", text)
	}
}
