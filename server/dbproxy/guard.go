// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"

	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/model"
	"next-terminal/server/repository"
)

// Guard 数据库会话使用的命令过滤器（会话建立时从资产授权绑定的命令过滤器加载）。
//
// 规则与 SSH 共用命令过滤器，在数据库会话里按语句匹配，不区分大小写：
//   - 正则：匹配去掉注释、合并空白后的语句，如 DROP|TRUNCATE；拦截类规则（allow 以外）也匹配原文；
//   - 命令：与语句开头的关键字一致，如 "drop table"、"flushall"、"config set"。
//     SQL 还会取出实际执行的语句再比较：EXPLAIN [ANALYZE …] 之后的语句、WITH 的各个子查询与主语句、
//     PREPARE … AS 之后的语句，并忽略 LOW_PRIORITY、IGNORE、TEMPORARY 等修饰词（"delete from" 也匹配 DELETE LOW_PRIORITY FROM）。
//
// 优先级数字越小越先匹配，第一条命中的规则决定该部分的结果，均未命中时放行。
// 一次提交里的多条语句、一条语句取出的多个部分、多种可能的词法设置（见 lexMode）分别判断，任一处被拦截即拦截。
//
// 只要绑定了规则，就按“拿不准就拒绝”处理：一次只能执行一条语句；无法确定服务器如何理解的写法（见 lexer）
// 与 MySQL 切换到其他字符集（多字节字符集会改变引号和反斜杠的含义）一律拒绝。
// 规则看不到的内容（存储过程与函数体、动态 SQL、Redis 脚本等）见 docs/DATABASE_ACCESS.md。
type Guard struct {
	rules []guardRule
}

type guardRule struct {
	rule   model.CommandFilterRule
	re     *regexp.Regexp
	tokens []string
}

// Decision 一次提交的过滤结果
type Decision struct {
	// 命中规则的动作：空为未命中，allow / reject，或其他流程（审批、告警等）定义的动作
	Action string
	Rule   *model.CommandFilterRule
	// 不是由规则、而是因为无法可靠检查（多条语句、写法不明确等）而拒绝时的说明
	Message string
}

// LoadGuard 加载过滤器；未绑定时返回 nil（不拦截）。绑定的过滤器读取失败或规则无效时返回错误，由调用方拒绝建立会话。
func LoadGuard(commandFilterId string) (*Guard, error) {
	if commandFilterId == "" || commandFilterId == "-" {
		return nil, nil
	}
	if _, err := repository.CommandFilterRepository.FindById(orgctx.Background(), commandFilterId); err != nil {
		return nil, errors.New("读取命令过滤器失败：" + err.Error())
	}
	rules, err := repository.CommandFilterRepository.FindRules(orgctx.Background(), commandFilterId)
	if err != nil {
		return nil, errors.New("读取命令过滤规则失败：" + err.Error())
	}
	return NewGuard(rules)
}

// NewGuard 编译启用的规则（rules 已按优先级排序）。启用的正则规则无法编译时返回错误，不跳过（跳过等于放开）。
func NewGuard(rules []model.CommandFilterRule) (*Guard, error) {
	g := &Guard{}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		c := guardRule{rule: r}
		if r.Type == model.CommandRuleTypeRegexp {
			re, err := regexp.Compile("(?is)" + r.Command)
			if err != nil {
				return nil, errors.New("命令过滤规则「" + r.Command + "」不是有效的正则表达式，请管理员修正")
			}
			c.re = re
		} else {
			for _, w := range strings.Fields(r.Command) {
				c.tokens = append(c.tokens, strings.ToUpper(w))
			}
			if len(c.tokens) == 0 {
				continue
			}
		}
		g.rules = append(g.rules, c)
	}
	return g, nil
}

// Active 是否有生效的规则
func (g *Guard) Active() bool {
	return g != nil && len(g.rules) > 0
}

// Check 检查一次提交的文本：SQL 为一个 COM_QUERY / Query / Parse 消息或网页客户端拆出的一条语句，
// Redis 为以空格连接的命令与参数（见 redisStatement）
func (g *Guard) Check(protocol, stmt string) Decision {
	if !g.Active() {
		return Decision{}
	}
	if protocol == nt.Redis {
		norm := strings.Join(strings.Fields(stmt), " ")
		return g.first(stmt, norm, leadingWords(norm, 8))
	}
	views, ambiguous := sqlViews(protocol, stmt)
	if ambiguous != "" {
		return structural("语句写法无法确定，已拒绝：" + ambiguous)
	}
	var best Decision
	multi := false
	for _, v := range views {
		if len(v.segs) > 1 {
			multi = true
		}
		for _, seg := range v.segs {
			tokens := sqlTokens(protocol, v.mode, seg)
			for _, heads := range commandSubjects(tokens) {
				best = stricter(best, g.first(stmt, seg, heads))
			}
			if protocol == nt.MySQL && !charsetAllowed(tokens, seg) {
				return structural("只能把字符集切换为 utf8mb4、utf8mb3、utf8、latin1、ascii 或 binary")
			}
		}
	}
	if multi && rank(best.Action) < rank(model.CommandRuleReject) {
		return structural("命令过滤规则生效时每次只能执行一条语句")
	}
	return best
}

// structural 不是由某条规则、而是因为无法可靠检查而拒绝
func structural(msg string) Decision {
	return Decision{Action: model.CommandRuleReject, Message: msg}
}

// first 按优先级返回第一条命中的规则：text 为规范化的语句，raw 为提交的原文，heads 为命令规则比较的关键字
func (g *Guard) first(raw, text string, heads []string) Decision {
	for i := range g.rules {
		r := &g.rules[i]
		matched := false
		if r.re != nil {
			matched = r.re.MatchString(text) || r.rule.Action != model.CommandRuleAllow && r.re.MatchString(raw)
		} else {
			matched = hasPrefixWords(heads, r.tokens)
		}
		if matched {
			return Decision{Action: r.rule.Action, Rule: &r.rule}
		}
	}
	return Decision{}
}

// rank 动作的严格程度：拦截 > 审批等其他动作 > 告警 > 放行 / 未命中
func rank(action string) int {
	switch action {
	case "", model.CommandRuleAllow:
		return 0
	case "alert":
		return 1
	case model.CommandRuleReject:
		return 3
	}
	return 2
}

func stricter(a, b Decision) Decision {
	if rank(b.Action) > rank(a.Action) || rank(b.Action) == rank(a.Action) && a.Action == "" {
		return b
	}
	return a
}

func hasPrefixWords(words, prefix []string) bool {
	if len(words) < len(prefix) {
		return false
	}
	for i := range prefix {
		if words[i] != prefix[i] {
			return false
		}
	}
	return true
}

// commandModifiers 命令规则比较时可以忽略的修饰词
var commandModifiers = map[string]bool{
	"LOW_PRIORITY": true, "HIGH_PRIORITY": true, "DELAYED": true, "QUICK": true, "IGNORE": true,
	"TEMPORARY": true, "TEMP": true, "ONLY": true, "CONCURRENTLY": true,
}

// explainOptions EXPLAIN 与被解释的语句之间可能出现的选项
var explainOptions = map[string]bool{
	"ANALYZE": true, "ANALYSE": true, "VERBOSE": true, "EXTENDED": true, "PARTITIONS": true, "FORMAT": true,
	"JSON": true, "TREE": true, "TRADITIONAL": true, "XML": true, "YAML": true, "TEXT": true, "COSTS": true,
	"BUFFERS": true, "TIMING": true, "SUMMARY": true, "SETTINGS": true, "WAL": true, "GENERIC_PLAN": true,
	"MEMORY": true, "SERIALIZE": true, "TRUE": true, "FALSE": true, "ON": true, "OFF": true, "INTO": true,
}

// mainVerbs WITH 之后可以作为主语句开头的关键字
var mainVerbs = map[string]bool{
	"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true, "MERGE": true, "REPLACE": true, "TABLE": true, "VALUES": true,
}

// commandSubjects 命令规则要比较的关键字序列：语句开头，以及其中实际执行的语句（见 Guard 的说明）
func commandSubjects(tokens []string) [][]string {
	var out [][]string
	var walk func(t []string, depth int)
	walk = func(t []string, depth int) {
		if depth > 4 || len(out) >= 32 {
			return
		}
		heads := words(t, 8)
		if len(heads) == 0 {
			return
		}
		out = append(out, heads)
		stripped := heads[:1:1]
		for _, w := range heads[1:] {
			if !commandModifiers[w] {
				stripped = append(stripped, w)
			}
		}
		if len(stripped) != len(heads) {
			out = append(out, stripped)
		}
		switch heads[0] {
		case "EXPLAIN", "DESCRIBE", "DESC":
			i := skipWord(t, 0)
			for i < len(t) {
				if t[i] == "(" {
					i = closeParen(t, i)
					continue
				}
				if t[i] == "," || t[i] == "'" || explainOptions[t[i]] {
					i++
					continue
				}
				break
			}
			walk(t[i:], depth+1)
		case "PREPARE":
			// PostgreSQL：PREPARE name [(类型…)] AS 语句
			for i := 1; i < len(t); i++ {
				if t[i] == "AS" {
					walk(t[i+1:], depth+1)
					break
				}
			}
		case "WITH":
			level := 0
			mainFound := false
			for i := skipWord(t, 0); i < len(t); i++ {
				switch t[i] {
				case "(":
					if level == 0 && (t[i-1] == "AS" || t[i-1] == "MATERIALIZED") {
						end := closeParen(t, i)
						walk(t[i+1:max(i+1, end-1)], depth+1)
						i = end - 1
						continue
					}
					level++
				case ")":
					level--
				default:
					if level == 0 && !mainFound && mainVerbs[t[i]] {
						mainFound = true
						walk(t[i:], depth+1)
					}
				}
			}
		}
	}
	walk(tokens, 0)
	return out
}

// words 开头的最多 n 个词，跳过括号与逗号，遇到引号停止
func words(t []string, n int) []string {
	var out []string
	for _, w := range t {
		if len(out) >= n || w == "'" {
			break
		}
		if w == "(" || w == ")" || w == "," {
			continue
		}
		out = append(out, w)
	}
	return out
}

// skipWord 跳过开头的标点和第一个词，返回其后的位置
func skipWord(t []string, i int) int {
	for i < len(t) && (t[i] == "(" || t[i] == ")" || t[i] == ",") {
		i++
	}
	return i + 1
}

// closeParen t[i] 为 "(" 时，返回匹配的 ")" 之后的位置
func closeParen(t []string, i int) int {
	level := 0
	for j := i; j < len(t); j++ {
		switch t[j] {
		case "(":
			level++
		case ")":
			level--
			if level == 0 {
				return j + 1
			}
		}
	}
	return len(t)
}

// mysqlCharsets 允许的连接字符集：单字节或 UTF-8，引号与反斜杠不会成为多字节字符的一部分
const mysqlCharsets = "['\"`]?(?:utf8mb4|utf8mb3|utf8|latin1|ascii|binary)['\"`]?"

var charsetChange = regexp.MustCompile(`(?is)^SET\s+(?:` +
	`NAMES\s+` + mysqlCharsets + "(?:\\s+COLLATE\\s+['\"`]?\\w+['\"`]?)?" +
	`|(?:CHARACTER\s+SET|CHARSET)\s+` + mysqlCharsets +
	`|(?:(?:SESSION|LOCAL)\s+|@@(?:SESSION\.|LOCAL\.)?)?CHARACTER_SET_CLIENT\s*:?=\s*` + mysqlCharsets +
	`)\s*;?$`)

// charsetAllowed MySQL 的 SET NAMES、SET CHARACTER SET 与 character_set_client 只能切换到允许的字符集
func charsetAllowed(tokens []string, seg string) bool {
	if len(tokens) == 0 || tokens[0] != "SET" {
		return true
	}
	for i, w := range tokens {
		if w == "NAMES" || w == "CHARSET" || w == "CHARACTER_SET_CLIENT" || w == "CHARACTER" && i+1 < len(tokens) && tokens[i+1] == "SET" {
			return charsetChange.MatchString(seg)
		}
	}
	return true
}

// mysqlCollationAllowed 握手时客户端选择的字符集（排序规则编号）是否允许
func mysqlCollationAllowed(id byte) bool {
	switch {
	case id == 0, // 未指定，按 utf8mb4 处理
		id == 45, id == 46, id >= 224 && id <= 247, id == 255, // utf8mb4
		id == 33, id == 76, id == 83, id >= 192 && id <= 215, id == 223, // utf8mb3
		id == 5, id == 8, id == 15, id == 31, id == 47, id == 48, id == 49, id == 94, // latin1
		id == 11, id == 65, // ascii
		id == 63: // binary
		return true
	}
	return false
}

// ActionContext 交给 ActionHook 处理的语句
type ActionContext struct {
	// Ctx 结束时（用户取消、会话断开）停止等待审批
	Ctx       context.Context
	SessionId string
	UserId    string
	AssetId   string
	Protocol  string
	// Statement 将要发送给数据库的语句：复核时是去掉注释、合并空白后的文本，审批人看到的与执行的是同一段文本
	Statement string
	Rule      model.CommandFilterRule
	// Waiting 复核工单创建后调用，statement 为提交复核的文本（网页客户端据此显示「等待审批」）；可为空
	Waiting func(ticketId, statement string)
}

// ActionResult ActionHook 的处理结果
type ActionResult struct {
	Allow bool
	// Message 拦截时显示给用户的说明（可为空）
	Message string
	// Review 复核结果（approved、rejected、timeout、canceled 等），写入审计记录
	Review string
}

// ActionHook 命令过滤规则里 allow / reject 以外的动作（审批 review、告警 alert）在数据库会话中的处理入口，
// 默认由 review.go 接入工单审批（见 ticketAction）。
// 未设置时：alert 放行（审计记录里保留动作），其余未知动作一律拦截，无法确认时不放开。
var ActionHook func(ctx ActionContext) ActionResult

// Verdict 一条语句的处理结论
type Verdict struct {
	Blocked bool
	// Action 命中规则的动作（审计用）
	Action  string
	Message string
	// Statement 实际发送给数据库的语句：通常与提交的相同，复核通过时为审批过的文本
	Statement string
	// Review 复核结果
	Review string
	// Deferred 预备语句命中复核或告警规则：预备时放行，每次执行时带参数复核或告警（见 resolveExecute）
	Deferred bool
	Rule     *model.CommandFilterRule
}

// resolve 把过滤结果换算成处理结论。复核规则先确定将要发送的文本（见 reviewStatement），
// 文本无法确定或去掉注释后命中拒绝规则时直接拦截，不创建工单
func resolve(g *Guard, d Decision, ctx ActionContext) Verdict {
	v := Verdict{Action: d.Action, Statement: ctx.Statement}
	switch d.Action {
	case "", model.CommandRuleAllow:
		return v
	case model.CommandRuleReject:
		v.Blocked, v.Message = true, d.Message
		return v
	}
	if ActionHook == nil || d.Rule == nil {
		v.Blocked = d.Action != model.CommandRuleAlert
		return v
	}
	ctx.Rule = *d.Rule
	if d.Action == model.CommandRuleReview {
		text, err := reviewStatement(ctx.Protocol, ctx.Statement)
		if err != nil {
			v.Blocked, v.Message = true, err.Error()
			return v
		}
		if again := g.Check(ctx.Protocol, text); again.Action == model.CommandRuleReject {
			v.Blocked, v.Message = true, again.Message
			return v
		}
		ctx.Statement, v.Statement = text, text
	}
	r := ActionHook(ctx)
	v.Blocked, v.Message, v.Review = !r.Allow, r.Message, r.Review
	return v
}

// resolvePrepare 协议层预备语句（MySQL COM_STMT_PREPARE、PostgreSQL Parse）的处理结论。
// 命中复核规则时预备本身放行（文本按复核的规则规范化，审批人看到的与预备的一致），但每次执行都要带参数单独审批；
// 命中告警规则时每次执行告警。其余与直接执行相同
func resolvePrepare(g *Guard, d Decision, ctx ActionContext) Verdict {
	if ActionHook == nil || d.Rule == nil || d.Action != model.CommandRuleReview && d.Action != model.CommandRuleAlert {
		return resolve(g, d, ctx)
	}
	v := Verdict{Action: d.Action, Statement: ctx.Statement, Deferred: true, Rule: d.Rule}
	if d.Action == model.CommandRuleReview {
		text, err := reviewStatement(ctx.Protocol, ctx.Statement)
		if err != nil {
			v.Blocked, v.Message = true, err.Error()
			return v
		}
		if again := g.Check(ctx.Protocol, text); again.Action == model.CommandRuleReject {
			v.Blocked, v.Message = true, again.Message
			return v
		}
		v.Statement = text
	}
	return v
}

// resolveExecute 预备语句的一次执行：prepared 为预备时的结论（Deferred），params 为这次绑定的参数（已转成可读文本）。
// 复核工单里是语句加参数，一次审批只放行这一次执行
func resolveExecute(prepared Verdict, params string, ctx ActionContext) Verdict {
	text := prepared.Statement
	if params != "" {
		text += "\n-- " + params
	}
	v := Verdict{Action: prepared.Action, Statement: text}
	if prepared.Action == model.CommandRuleReview && utf8.RuneCountInString(text) > reviewMaxRunes {
		v.Blocked, v.Message = true, errReviewTooLong.Error()
		return v
	}
	if ActionHook == nil || prepared.Rule == nil {
		v.Blocked = prepared.Action != model.CommandRuleAlert
		return v
	}
	ctx.Rule, ctx.Statement = *prepared.Rule, text
	r := ActionHook(ctx)
	v.Blocked, v.Message, v.Review = !r.Allow, r.Message, r.Review
	return v
}
