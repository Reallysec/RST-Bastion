// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"reflect"
	"testing"

	"next-terminal/server/model"
)

func TestSplitStatements(t *testing.T) {
	cases := []struct {
		protocol, in string
		want         []string
	}{
		{"mysql", "select 1; select 2;", []string{"select 1", "select 2"}},
		{"mysql", "select ';'; select `a;b` from t -- c;\n; # x;\nselect \"q\\\";\"", []string{"select ';'", "select `a;b` from t -- c;", "# x;\nselect \"q\\\";\""}},
		{"mysql", "/* only comment; */ ;  ; select 1", []string{"select 1"}},
		{"postgresql", "do $$ begin perform 1; end $$; select 'it''s;'", []string{"do $$ begin perform 1; end $$", "select 'it''s;'"}},
		{"postgresql", "select $tag$;$tag$; /* a /* nested; */ still; */ select 2", []string{"select $tag$;$tag$", "/* a /* nested; */ still; */ select 2"}},
	}
	for _, c := range cases {
		if got := SplitStatements(c.protocol, c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("SplitStatements(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalize(t *testing.T) {
	cases := []struct{ protocol, in, want string }{
		{"mysql", "DR/**/OP", "DR OP"},
		{"mysql", "/*!50000 DROP */ TABLE t", "DROP TABLE t"},
		{"mysql", "/* x */\n  drop\ttable -- y\n t", "drop table t"},
		{"postgresql", "/* x */ TRUNCATE t", "TRUNCATE t"},
	}
	for _, c := range cases {
		if got := Normalize(c.protocol, c.in); got != c.want {
			t.Errorf("Normalize(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestReturnsRows(t *testing.T) {
	for stmt, want := range map[string]bool{
		"select 1": true, "  (SELECT 1)": true, "show tables": true, "/* c */ with x as (select 1) select * from x": true,
		"update t set a=1": false, "insert into t values (1)": false, "use db": false,
	} {
		if got := returnsRows(stmt); got != want {
			t.Errorf("returnsRows(%q) = %v", stmt, got)
		}
	}
}

func rules(rs ...model.CommandFilterRule) []model.CommandFilterRule {
	for i := range rs {
		rs[i].Enabled = true
		rs[i].Priority = i
	}
	return rs
}

func TestGuard(t *testing.T) {
	g, err := NewGuard(rules(
		model.CommandFilterRule{Type: model.CommandRuleTypeCommand, Command: "drop table audit_keep", Action: model.CommandRuleAllow},
		model.CommandFilterRule{Type: model.CommandRuleTypeRegexp, Command: `DROP|TRUNCATE`, Action: model.CommandRuleReject},
		model.CommandFilterRule{Type: model.CommandRuleTypeCommand, Command: "flushall", Action: model.CommandRuleReject},
		model.CommandFilterRule{Type: model.CommandRuleTypeCommand, Command: "config set", Action: model.CommandRuleReject},
		model.CommandFilterRule{Type: model.CommandRuleTypeCommand, Command: "delete", Action: "review"},
	))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		protocol, stmt, action string
	}{
		{"mysql", "drop table t", "reject"},
		{"mysql", "select 1; DROP TABLE t", "reject"},
		{"mysql", "/*!50000 truncate */ t", "reject"},
		{"mysql", "DROP TABLE audit_keep", "allow"},
		{"postgresql", "select * from dropbox", "reject"}, // 正则按管理员写的匹配
		{"postgresql", "select 1", ""},
		{"postgresql", "update t set a = 1", ""},
		{"postgresql", "with x as (select 1) delete from t", "review"},
		{"postgresql", "DELETE FROM t", "review"},
		{"redis", "FLUSHALL", "reject"},
		{"redis", "flushall async", "reject"},
		{"redis", "CONFIG SET dir /tmp", "reject"},
		{"redis", "CONFIG GET dir", ""},
		{"redis", "GET flushall", ""},
	}
	for _, c := range cases {
		if got := g.Check(c.protocol, c.stmt).Action; got != c.action {
			t.Errorf("Check(%s, %q) = %q, want %q", c.protocol, c.stmt, got, c.action)
		}
	}

	var nilGuard *Guard
	if d := nilGuard.Check("mysql", "drop database x"); d.Action != "" {
		t.Errorf("nil guard should allow, got %q", d.Action)
	}
	if _, err := NewGuard(rules(model.CommandFilterRule{Type: model.CommandRuleTypeRegexp, Command: "(", Action: "reject"})); err == nil {
		t.Error("invalid regexp must fail instead of being skipped")
	}
}

func TestResolve(t *testing.T) {
	h := ActionHook
	ActionHook = nil
	defer func() { ActionHook = h }()
	rule := &model.CommandFilterRule{Action: "review"}
	ctx := ActionContext{Protocol: "mysql", Statement: "DELETE FROM t"}
	if !resolve(nil, Decision{Action: "review", Rule: rule}, ctx).Blocked {
		t.Error("unknown action without hook must block")
	}
	if resolve(nil, Decision{Action: "alert", Rule: rule}, ctx).Blocked {
		t.Error("alert without hook allows")
	}
	ActionHook = func(c ActionContext) ActionResult { return ActionResult{Allow: c.Rule.Action == "review"} }
	if resolve(nil, Decision{Action: "review", Rule: rule}, ctx).Blocked {
		t.Error("hook decides")
	}
	if !resolve(nil, Decision{Action: "reject", Rule: rule}, ctx).Blocked {
		t.Error("reject never goes to hook")
	}
}

func TestSplitRedisArgs(t *testing.T) {
	cases := map[string][]string{
		`set k v`:                {"set", "k", "v"},
		`set "a b" 'c d'`:        {"set", "a b", "c d"},
		`set k "line\nnext\x41"`: {"set", "k", "line\nnextA"},
		`  get   key  `:          {"get", "key"},
		`set k 'it\'s'`:          {"set", "k", "it's"},
		``:                       nil,
	}
	for in, want := range cases {
		got, err := SplitRedisArgs(in)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("SplitRedisArgs(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := SplitRedisArgs(`set "k`); err == nil {
		t.Error("unbalanced quotes")
	}
}

func TestTokens(t *testing.T) {
	s := newTokenStore()
	issue := func(user string) *Token {
		t.Helper()
		tok, err := s.Issue(user, "a1", "", "mysql")
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	tok := issue("u1")
	if _, ok := s.Begin(tok.ID, "postgresql"); ok {
		t.Fatal("token is bound to its protocol")
	}
	got, ok := s.Begin(tok.ID, "mysql")
	if !ok || got.Secret != tok.Secret || got.AssetId != "a1" {
		t.Fatal("begin")
	}
	s.Finish(tok.ID, true)
	for i := 0; i < TokenMaxUses; i++ {
		if !s.Consume(tok.ID) {
			t.Fatalf("use %d", i)
		}
	}
	if s.Consume(tok.ID) {
		t.Fatal("token must be exhausted")
	}

	// 失败次数：进行中的认证也占用次数，并发尝试不能超过上限
	tok2 := issue("u1")
	for i := 0; i < tokenMaxFailures; i++ {
		if _, ok := s.Begin(tok2.ID, "mysql"); !ok {
			t.Fatalf("attempt %d", i)
		}
	}
	if _, ok := s.Begin(tok2.ID, "mysql"); ok {
		t.Fatal("concurrent attempts beyond the limit must be refused")
	}
	for i := 0; i < tokenMaxFailures; i++ {
		s.Finish(tok2.ID, false)
	}
	if _, ok := s.Begin(tok2.ID, "mysql"); ok {
		t.Fatal("token must be revoked after failures")
	}

	tok3 := issue("u1")
	s.m[tok3.ID].Expires = s.m[tok3.ID].Expires.Add(-2 * TokenTTL)
	if _, ok := s.Begin(tok3.ID, "mysql"); ok {
		t.Fatal("expired token")
	}

	// 作废：按用户与资产
	tok4 := issue("u2")
	if n := s.Revoke("u1", "other"); n != 0 {
		t.Fatalf("revoked %d tokens of another asset", n)
	}
	s.Revoke("u2", "a1")
	if _, ok := s.Begin(tok4.ID, "mysql"); ok {
		t.Fatal("revoked token")
	}
}

func TestTokenRateLimit(t *testing.T) {
	s := newTokenStore()
	for i := 0; i < tokenIssueBurst; i++ {
		if _, err := s.Issue("u1", "a1", "", "mysql"); err != nil {
			t.Fatalf("issue %d: %v", i, err)
		}
	}
	if _, err := s.Issue("u1", "a1", "", "mysql"); err == nil {
		t.Fatal("issuing beyond the burst must be refused")
	}
	if _, err := s.Issue("u2", "a1", "", "mysql"); err != nil {
		t.Fatal("other users are not limited")
	}
	// 窗口过去之后可以继续签发，但每个用户只保留最近的若干个令牌
	for round := 0; round < 3; round++ {
		for u, list := range s.issued {
			for i := range list {
				list[i] = list[i].Add(-2 * tokenIssueWindow)
			}
			s.issued[u] = list
		}
		for i := 0; i < tokenIssueBurst; i++ {
			if _, err := s.Issue("u1", "a1", "", "mysql"); err != nil {
				t.Fatal(err)
			}
		}
	}
	n := 0
	for _, tok := range s.m {
		if tok.UserId == "u1" {
			n++
		}
	}
	if n != tokenMaxPerUser {
		t.Fatalf("user keeps %d tokens, want %d", n, tokenMaxPerUser)
	}
}

func TestCommandTagRows(t *testing.T) {
	for tag, want := range map[string]int64{"SELECT 3": 3, "INSERT 0 5": 5, "UPDATE 2\x00": 2, "CREATE TABLE": -1, "BEGIN": -1} {
		if got := commandTagRows(tag); got != want {
			t.Errorf("commandTagRows(%q) = %d", tag, got)
		}
	}
}

func TestCSVSafe(t *testing.T) {
	for in, want := range map[string]string{"=1+1": "'=1+1", "-2": "-2", "-2+cmd": "'-2+cmd", "@x": "'@x", "abc": "abc", "": ""} {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q) = %q", in, got)
		}
	}
}

// 锚定开头的正则：注释写在语句前面、关键字之间用注释分隔时，按规范化后的形式命中
func TestGuardNormalizedMatch(t *testing.T) {
	g, err := NewGuard(rules(model.CommandFilterRule{Type: model.CommandRuleTypeRegexp, Command: `^drop\s+table`, Action: model.CommandRuleReject}))
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"/* hi */ DROP/**/TABLE t", "-- x\ndrop   table t", "/*!40000 DROP TABLE */ t"} {
		if got := g.Check("mysql", stmt).Action; got != "reject" {
			t.Errorf("Check(%q) = %q", stmt, got)
		}
	}
}
