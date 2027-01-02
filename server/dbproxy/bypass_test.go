// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"next-terminal/server/model"
)

// 评审中发现的绕过写法与相关的回归用例：过滤规则生效时，拿不准就拒绝

func mustGuard(t *testing.T, rs ...model.CommandFilterRule) *Guard {
	t.Helper()
	g, err := NewGuard(rules(rs...))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func cmdRule(cmd, action string) model.CommandFilterRule {
	return model.CommandFilterRule{Type: model.CommandRuleTypeCommand, Command: cmd, Action: action}
}

func reRule(re, action string) model.CommandFilterRule {
	return model.CommandFilterRule{Type: model.CommandRuleTypeRegexp, Command: re, Action: action}
}

type guardCase struct {
	protocol, stmt string
	blocked        bool
}

func checkCases(t *testing.T, g *Guard, cases []guardCase) {
	t.Helper()
	for _, c := range cases {
		blocked := blockedNoHook(g, c.protocol, c.stmt)
		if blocked != c.blocked {
			d := g.Check(c.protocol, c.stmt)
			t.Errorf("%s %q: blocked=%v, want %v (action=%q message=%q)", c.protocol, c.stmt, blocked, c.blocked, d.Action, d.Message)
		}
	}
}

func TestBypassLexer(t *testing.T) {
	// 只用命令规则：正则规则会匹配原文，掩盖词法问题
	g := mustGuard(t, cmdRule("drop table", "reject"))
	checkCases(t, g, []guardCase{
		// H1 PostgreSQL
		{"postgresql", "DROP--x\rTABLE t", true},                                    // -- 注释在 \r 结束
		{"postgresql", "SELECT E'\\''; DROP/**/TABLE t; --'", true},                 // E'' 里的 \' 是转义
		{"postgresql", "SELECT e'\\\\'; DROP TABLE t", true},                        // 小写 e
		{"postgresql", "SELECT 1 AS x$a$; DROP/**/TABLE t; SELECT 1 AS y$a$", true}, // 标识符里的 $ 不是引用
		{"postgresql", "SELECT 1$a$ -- $a$; DROP TABLE t", true},                    // 数字后的 $ 因版本而异
		{"postgresql", "SELECT 'x\\' -- ' ; DROP TABLE t", true},                    // standard_conforming_strings=off
		{"postgresql", "SELECT $$a;b$$, 'C:\\', E'\\n', \"x$y$\"", false},           // 正常写法不受影响
		{"postgresql", "SELECT 1; SELECT 2", true},                                  // 一次一条
		{"postgresql", "SELECT 1;", false},
		// H2 MySQL
		{"mysql", "DROP--\x01x\nTABLE t", true},               // -- 后面是控制字符
		{"mysql", "DROP--\x0cx\nTABLE t", true},               // 换页符
		{"mysql", "DROP--\x7fx\nTABLE t", true},               // DEL
		{"mysql", "DROP--x TABLE t", false},                   // 不是注释：DROP - -x …，开头不是 DROP TABLE（数据库报语法错误）
		{"mysql", "SELECT 1 --\x80x\nDROP TABLE t", true},     // 取决于字符集
		{"mysql", "SELECT '\\'; DROP/**/TABLE t; -- '", true}, // NO_BACKSLASH_ESCAPES
		{"mysql", "SELECT \"\\\"; DROP TABLE t; -- \"", true}, // ANSI_QUOTES
		{"mysql", "/*M!100000 DROP */ TABLE t", true},         // MariaDB 可执行注释
		{"mysql", "/*!50000 DROP */ TABLE t", true},
		{"mysql", "/*!00000 SELECT '*/' */ DROP TABLE t", true}, // 可执行注释的结束位置不明确
		{"mysql", "SELECT 1; DROP TABLE t", true},
		{"mysql", "SELECT 1 -- x\x00\nDROP TABLE t", true}, // 空字符
		{"mysql", "INSERT INTO t VALUES ('O\\'Brien', \"a\\\"b\")", false},
		{"mysql", "/*!40101 SET NAMES utf8mb4 */", false},
		{"mysql", "SELECT `a``b` FROM t # c", false},
	})
}

func TestBypassCharset(t *testing.T) {
	g := mustGuard(t, cmdRule("drop table", "reject"))
	checkCases(t, g, []guardCase{
		{"mysql", "SET NAMES gbk", true},
		{"mysql", "SET NAMES 'sjis'", true},
		{"mysql", "SET CHARACTER SET big5", true},
		{"mysql", "SET CHARSET gb18030", true},
		{"mysql", "SET character_set_client = cp932", true},
		{"mysql", "SET autocommit = 1, character_set_client = gbk", true},
		{"mysql", "SET NAMES DEFAULT", true},
		{"mysql", "SET GLOBAL character_set_client = utf8mb4", true},
		{"mysql", "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci", false},
		{"mysql", "set names 'latin1'", false},
		{"mysql", "SET @@session.character_set_client = 'utf8'", false},
		{"mysql", "SET CHARACTER SET binary", false},
		{"mysql", "SELECT @@character_set_client", false},
		{"mysql", "SET @x = 'names'", false},
	})
	for id, want := range map[byte]bool{0: true, 45: true, 255: true, 33: true, 8: true, 63: true, 28: false, 248: false, 13: false, 1: false, 95: false} {
		if got := mysqlCollationAllowed(id); got != want {
			t.Errorf("mysqlCollationAllowed(%d) = %v", id, got)
		}
	}
}

// H4：放行规则只对命中的那一部分生效，任一部分被拦截即拦截
func TestBypassAllowRule(t *testing.T) {
	g := mustGuard(t, cmdRule("select", "allow"), reRule(`drop`, "reject"))
	checkCases(t, g, []guardCase{
		{"mysql", "SELECT 1; DROP TABLE t", true},
		{"postgresql", "SELECT 1; DROP TABLE t", true},
		{"mysql", "SELECT 1", false},
	})
	g = mustGuard(t, reRule(`^\s*select`, "allow"), reRule(`drop`, "reject"))
	checkCases(t, g, []guardCase{
		{"postgresql", "select 1; drop table t", true},
		{"postgresql", "/* select */ drop table t", true}, // 放行规则不匹配注释里的内容
	})
	g = mustGuard(t, reRule(`select`, "allow"), cmdRule("drop", "reject"))
	checkCases(t, g, []guardCase{
		{"mysql", "DROP TABLE t -- select", true},
		{"mysql", "DROP TABLE t /* select */", true},
	})
	// 审批等其他动作比放行严格，比拒绝宽松
	g = mustGuard(t, cmdRule("delete", "review"), cmdRule("drop", "reject"))
	if d := g.Check("postgresql", "DELETE FROM t"); d.Action != "review" {
		t.Errorf("review rule: %q", d.Action)
	}
}

// M6：命令规则匹配实际执行的语句
func TestCommandSubjects(t *testing.T) {
	g := mustGuard(t, cmdRule("delete from", "reject"), cmdRule("drop table", "reject"))
	checkCases(t, g, []guardCase{
		{"postgresql", "WITH x AS (SELECT 1) DELETE FROM t", true},
		{"postgresql", "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d", true},
		{"postgresql", "WITH RECURSIVE a(n) AS (SELECT 1), b AS MATERIALIZED (DELETE FROM t) SELECT 1", true},
		{"postgresql", "EXPLAIN ANALYZE DELETE FROM t", true},
		{"postgresql", "EXPLAIN (ANALYZE, FORMAT JSON) DELETE FROM t", true},
		{"postgresql", "PREPARE p (int) AS DELETE FROM t WHERE id = $1", true},
		{"mysql", "DELETE LOW_PRIORITY QUICK IGNORE FROM t", true},
		{"mysql", "EXPLAIN ANALYZE FORMAT=TREE DELETE FROM t", true},
		{"mysql", "DROP TEMPORARY TABLE t", true},
		{"mysql", "SELECT 'delete from t'", false},
		{"postgresql", "WITH x AS (SELECT 'delete from t') SELECT * FROM x", false},
		{"postgresql", "SELECT * FROM deleted_rows", false},
	})
}

// H3：网页 Redis 先拆分再检查，检查的就是执行的参数
func TestBypassRedisWeb(t *testing.T) {
	g := mustGuard(t, cmdRule("flushall", "reject"), cmdRule("config set", "reject"))
	for _, line := range []string{`"flush\x61ll"`, `'FLUSHALL'`, `CONFIG "SET" dir /tmp`, `config 'set' dir /tmp`} {
		args, err := SplitRedisArgs(line)
		if err != nil {
			t.Fatal(err)
		}
		if !blockedNoHook(g, "redis", redisStatement(toBytes(args))) {
			t.Errorf("%s must be blocked (parsed as %q)", line, args)
		}
	}
}

func TestLexerNormalize(t *testing.T) {
	for _, c := range []struct{ protocol, in, want string }{
		{"postgresql", "DROP--x\rTABLE t", "DROP TABLE t"},
		{"mysql", "DROP--\x01x\nTABLE t", "DROP TABLE t"},
		{"mysql", "/*M!100000 DROP */ TABLE t", "DROP TABLE t"},
		{"mysql", "/*!50000 SET x=1; SET y=2 */", "SET x=1; SET y=2"},
	} {
		if got := Normalize(c.protocol, c.in); got != c.want {
			t.Errorf("Normalize(%s, %q) = %q, want %q", c.protocol, c.in, got, c.want)
		}
	}
	if got := SplitStatements("mysql", "/*!50000 SET x=1; SET y=2 */"); len(got) != 2 {
		t.Errorf("semicolon inside executable comment separates statements: %q", got)
	}
	if _, amb := sqlViews("postgresql", "SELECT a$b$"); amb == "" {
		t.Error("$ after identifier must be ambiguous")
	}
	if _, amb := sqlViews("postgresql", "SELECT $1, $$x$$"); amb != "" {
		t.Errorf("parameters and dollar quotes are not ambiguous: %s", amb)
	}
}

func TestAuditText(t *testing.T) {
	short, cut, digest := auditText("select 1")
	sum := sha256.Sum256([]byte("select 1"))
	if short != "select 1" || cut || digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("short statement: %q %v %s", short, cut, digest)
	}
	long := "select '" + strings.Repeat("中", 5000) + "' -- tail marker"
	text, cut, digest := auditText(long)
	sum = sha256.Sum256([]byte(long))
	if !cut || digest != hex.EncodeToString(sum[:]) {
		t.Fatal("long statement must be truncated with the digest of the full text")
	}
	if !utf8.ValidString(text) || !strings.HasPrefix(text, "select '中") || !strings.HasSuffix(text, "tail marker") || !strings.Contains(text, "省略") {
		t.Fatalf("head and tail must be kept on rune boundaries: %q…", text[:40])
	}
	if len(text) > auditHeadBytes+auditTailBytes+64 {
		t.Fatalf("audit text too long: %d", len(text))
	}
	if s, cut := truncateBytes("a中b", 2); s != "a" || !cut {
		t.Fatalf("truncateBytes cut inside a rune: %q", s)
	}
	if s := tailBytes("a中b", 2); s != "b" {
		t.Fatalf("tailBytes cut inside a rune: %q", s)
	}
}

// M3：明文密码只发给校验证书的 TLS 连接，否则用资产上填写的公钥加密，不向服务器索取公钥
func TestMySQLAuthPolicy(t *testing.T) {
	nonce := []byte("01234567890123456789")
	insecure := mysqlAuth{password: "pw"}
	if _, err := insecure.data(pluginClear, nonce); !errors.Is(err, errMySQLClear) {
		t.Errorf("clear password without verified TLS: %v", err)
	}
	if _, err := insecure.data(pluginSha256, nonce); !errors.Is(err, errMySQLSha256) {
		t.Errorf("sha256_password without verified TLS or pinned key: %v", err)
	}
	if _, err := insecure.full(nonce, errMySQLFullAuth); !errors.Is(err, errMySQLFullAuth) {
		t.Errorf("caching_sha2 full auth without verified TLS or pinned key: %v", err)
	}
	verified := mysqlAuth{password: "pw", verified: true}
	if out, err := verified.full(nonce, errMySQLFullAuth); err != nil || string(out) != "pw\x00" {
		t.Errorf("verified TLS sends the password: %q %v", out, err)
	}
	pinned := mysqlAuth{password: "pw", publicKey: "not a key"}
	if _, err := pinned.full(nonce, errMySQLFullAuth); err == nil || errors.Is(err, errMySQLFullAuth) {
		t.Errorf("pinned key is used (and must be valid): %v", err)
	}
	if (&Target{TLS: "require"}).Verified() || !(&Target{TLS: "verify"}).Verified() {
		t.Error("only verify mode counts as verified")
	}
	if proxyCaps&clientMultiStatements != 0 || relayCaps&clientMultiStatements != 0 {
		t.Error("the proxy must never negotiate CLIENT_MULTI_STATEMENTS")
	}
}

func TestRuleTemplate(t *testing.T) {
	var rs []model.CommandFilterRule
	for _, re := range ruleTemplate {
		rs = append(rs, reRule(re, "reject"))
	}
	g := mustGuard(t, rs...)
	checkCases(t, g, []guardCase{
		{"redis", "EVAL \"return 1\" 0", true},
		{"redis", "script load x", true},
		{"redis", "FUNCTION LOAD x", true},
		{"redis", "evalsha abc 0", true},
		{"redis", "FCALL f 0", true},
		{"redis", "CONFIG SET dir /tmp", true},
		{"redis", "FLUSHALL", true},
		{"redis", "GET evaluation", false},
		{"redis", "CONFIG GET maxmemory", false},
		{"mysql", "PREPARE s FROM @q", true},
		{"mysql", "prepare s from @q", true},
		{"postgresql", "execute s(1)", true},
		{"postgresql", "do language plpgsql $$ begin execute 'drop table t'; end $$", true},
		{"mysql", "EXECUTE s", true},
		{"mysql", "CALL p()", true},
		{"mysql", "CREATE DEFINER=`root`@`%` PROCEDURE p() BEGIN END", true},
		{"mysql", "CREATE EVENT e ON SCHEDULE EVERY 1 DAY DO DELETE FROM t", true},
		{"mysql", "/*!50003 CREATE TRIGGER tr BEFORE INSERT ON t FOR EACH ROW SET NEW.a = 1 */", true},
		{"mysql", "SELECT * FROM t INTO OUTFILE '/tmp/x'", true},
		{"mysql", "SELECT LOAD_FILE('/etc/passwd')", true},
		{"postgresql", "DO $$ BEGIN PERFORM 1; END $$", true},
		{"postgresql", "CREATE OR REPLACE FUNCTION f() RETURNS int AS $$ SELECT 1 $$ LANGUAGE sql", true},
		{"postgresql", "CREATE RULE r AS ON SELECT TO t DO INSTEAD SELECT 1", true},
		{"postgresql", "COPY t TO PROGRAM 'id'", true},
		{"postgresql", "SELECT pg_read_file('/etc/passwd')", true},
		{"postgresql", "SELECT * FROM documents WHERE body LIKE '%execute%'", false},
		{"postgresql", "UPDATE t SET done = true", false},
		{"mysql", "SELECT 1", false},
	})
}

// fakeClient 记录 Close 是否发生在 Exec 执行期间
type fakeClient struct {
	running   atomic.Bool
	closed    chan struct{}
	violation atomic.Bool
}

func (f *fakeClient) Exec(ctx context.Context, stmt string, lim Limits) (*Result, error) {
	f.running.Store(true)
	<-ctx.Done()
	time.Sleep(20 * time.Millisecond) // 驱动清理连接需要一点时间
	f.running.Store(false)
	return &Result{Kind: "error", Error: ctx.Err().Error()}, nil
}
func (f *fakeClient) Browse(context.Context, BrowseRequest) ([]Entry, error) { return nil, nil }
func (f *fakeClient) Use(context.Context, string) error                      { return nil }
func (f *fakeClient) ServerVersion() string                                  { return "" }
func (f *fakeClient) Database() string                                       { return "" }
func (f *fakeClient) Close() error {
	if f.running.Load() {
		f.violation.Store(true)
	}
	close(f.closed)
	return nil
}

// L6：强制断开时先取消正在执行的语句，等它退出后再关闭上游连接
func TestWebCloseWaitsForRunningRequest(t *testing.T) {
	fc := &fakeClient{closed: make(chan struct{})}
	w := &webConn{client: fc}
	started := make(chan struct{})
	go func() {
		w.run.Lock()
		defer w.run.Unlock()
		ctx, cancel := context.WithCancel(tctx)
		w.mu.Lock()
		w.cancel = cancel
		w.mu.Unlock()
		close(started)
		_, _ = fc.Exec(ctx, "select sleep(10)", Limits{})
	}()
	<-started
	for !fc.running.Load() {
		time.Sleep(time.Millisecond)
	}
	w.close()
	select {
	case <-fc.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("client was not closed")
	}
	if fc.violation.Load() {
		t.Fatal("client closed while a statement was running")
	}
	w.run.Lock()
	closed := w.closed
	w.run.Unlock()
	if !closed {
		t.Fatal("queued requests must see the connection as closed")
	}
}

// blockedNoHook 不接工单审批时的结论（复核按拦截、告警按放行）
func blockedNoHook(g *Guard, protocol, stmt string) bool {
	h := ActionHook
	ActionHook = nil
	defer func() { ActionHook = h }()
	return resolve(g, g.Check(protocol, stmt), ActionContext{Protocol: protocol, Statement: stmt}).Blocked
}

// MySQL 的 PREPARE … FROM '文本'：加注释、可执行注释、带引号的名称或在文本里用转义，都不能绕过命令规则
func TestBypassMySQLPrepare(t *testing.T) {
	l := testLive(mustGuard(t, cmdRule("DROP", model.CommandRuleReject)))
	for _, s := range []string{
		"PREPARE s FROM 'DROP TABLE t'",
		"PREPARE/**/s FROM 'DROP TABLE t'",
		"PREPARE s/**/FROM/**/'DROP TABLE t'",
		"PREPARE s FROM 'DROP TABLE t' -- x",
		"/*!PREPARE s FROM 'DROP TABLE t'*/",
		"/*!50000 PREPARE */ s FROM 'DROP TABLE t'",
		"PREPARE`a b`FROM'DROP TABLE t'",
		"PREPARE `a b` FROM 'DROP TABLE t'",
		"PREPARE s FROM'DROP TABLE t'",
		"PREPARE s FROM '-- x\nDROP TABLE t'",
		`PREPARE s FROM '-- x\nDROP TABLE t'`,
		`PREPARE s FROM 'DROP\tTABLE t'`,
	} {
		if v := l.Check(context.Background(), s, nil); !v.Blocked {
			t.Errorf("%q 绕过了拒绝规则", s)
		}
	}
	for _, s := range []string{"PREPARE s FROM 'SELECT 1'", "PREPARE/**/s FROM 'SELECT \\'DROP\\''", "PREPARE `a b` FROM 'SELECT 1'", "PREPARE s FROM @v"} {
		if v := l.Check(context.Background(), s, nil); v.Blocked {
			t.Errorf("%q 不应被拦截：%s", s, v.Message)
		}
	}
}
