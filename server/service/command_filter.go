// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"next-terminal/server/common/orgctx"
	"next-terminal/server/common/term"
	"next-terminal/server/i18n"
	"next-terminal/server/model"
	"next-terminal/server/repository"
)

var CommandFilterService = new(commandFilterService)

type commandFilterService struct {
	baseService
}

// ValidateRule 检查规则字段；正则规则必须能编译
func (s commandFilterService) ValidateRule(rule *model.CommandFilterRule) error {
	rule.Command = strings.TrimSpace(rule.Command)
	if rule.Command == "" {
		return errors.New("请填写命令或正则表达式")
	}
	switch rule.Type {
	case model.CommandRuleTypeCommand:
		rule.Command = normalizeCommand(rule.Command)
	case model.CommandRuleTypeRegexp:
		if _, err := regexp.Compile(rule.Command); err != nil {
			return errors.New("正则表达式不正确：" + err.Error())
		}
	default:
		return errors.New("规则类型只能是命令或正则")
	}
	switch rule.Action {
	case model.CommandRuleReject, model.CommandRuleAllow:
	case model.CommandRuleReview, model.CommandRuleAlert:
		// 专业版功能：新建或改成这两种动作时由接口检查授权（见 api/command_filter.go）
	default:
		return errors.New("动作只能是拒绝、放行、复核或告警")
	}
	return nil
}

type compiledRule struct {
	rule   model.CommandFilterRule
	re     *regexp.Regexp
	tokens []string // 命令类型规则规范化后的词
}

// CommandGuard 一个会话使用的命令过滤器（会话建立时加载，之后修改规则对已打开的会话不生效）
type CommandGuard struct {
	rules     []compiledRule
	mu        sync.Mutex
	typed     []rune // 自上次回车以来键入的字符
	navigated bool   // 自上次回车以来按过调出历史命令的键
	edited    bool   // 自上次回车以来按过光标移动、Tab、Ctrl+K/W/Y 等编辑键：键入的字符不再等于将要执行的内容
	// 命令复核可用（见 CommandReviewAvailable）：不可用时复核规则按拒绝处理（不放开限制）
	reviewEnabled bool
}

// LoadCommandGuard 加载过滤器；未绑定过滤器时返回 nil（不拦截）。
// 绑定的过滤器读取失败时返回错误，由调用方拒绝建立会话，而不是放开限制。
func (s commandFilterService) LoadCommandGuard(commandFilterId string) (*CommandGuard, error) {
	if commandFilterId == "" || commandFilterId == "-" {
		return nil, nil
	}
	// 过滤器 ID 来自已按组织创建的会话
	if _, err := repository.CommandFilterRepository.FindById(orgctx.Background(), commandFilterId); err != nil {
		return nil, errors.New("读取命令过滤器失败：" + err.Error())
	}
	rules, err := repository.CommandFilterRepository.FindRules(orgctx.Background(), commandFilterId)
	if err != nil {
		return nil, errors.New("读取命令过滤规则失败：" + err.Error())
	}
	// 启用的正则规则无法编译时拒绝建立会话，而不是跳过这条规则（跳过等于放开）
	for _, r := range rules {
		if r.Enabled && r.Type == model.CommandRuleTypeRegexp {
			if _, err := regexp.Compile(r.Command); err != nil {
				return nil, errors.New("命令过滤规则「" + r.Command + "」不是有效的正则表达式，请管理员修正")
			}
		}
	}
	g := NewCommandGuard(rules)
	g.reviewEnabled = CommandReviewAvailable()
	return g, nil
}

// NewCommandGuard 按优先级编译规则，跳过停用和无效的规则
func NewCommandGuard(rules []model.CommandFilterRule) *CommandGuard {
	g := &CommandGuard{}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		c := compiledRule{rule: r}
		if r.Type == model.CommandRuleTypeRegexp {
			re, err := regexp.Compile(r.Command)
			if err != nil {
				continue
			}
			c.re = re
		} else {
			c.rule.Command = normalizeCommand(r.Command)
			c.tokens = commandTokens(c.rule.Command)
		}
		g.rules = append(g.rules, c)
	}
	return g
}

// normalizeCommand 合并连续空白
func normalizeCommand(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// commandSegments 把一行命令按管道、; && || &、子 shell 与命令替换（( ) { } $( ) 反引号）拆成多段，每段去掉 sudo 等前缀
var segmentSep = regexp.MustCompile("\\|\\||&&|\\$\\(|[;|&\\n(){}`]")

// wrapperCommands 只是包装另一条命令执行的程序：检查时跳过它们（及其选项），看被包装的命令
var wrapperCommands = map[string]bool{
	"sudo": true, "doas": true, "env": true, "exec": true, "command": true, "builtin": true,
	"nohup": true, "time": true, "nice": true, "ionice": true, "timeout": true, "stdbuf": true,
	"setsid": true, "chroot": true, "busybox": true, "xargs": true, "watch": true, "strace": true,
}

var envAssignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// commandName 去掉引号、反斜杠和路径：/sbin/reboot、\reboot、'reboot'、r""eboot 都视为 reboot
func commandName(word string) string {
	word = strings.NewReplacer(`"`, "", "'", "", `\`, "").Replace(word)
	// vim 等程序里的 :!cmd 同样会执行命令
	word = strings.TrimLeft(word, ":!")
	if i := strings.LastIndex(word, "/"); i >= 0 {
		word = word[i+1:]
	}
	return word
}

// commandTokens 把规则内容规范成词序列（第一个词为命令名）
func commandTokens(rule string) []string {
	tokens := strings.Fields(rule)
	if len(tokens) == 0 {
		return nil
	}
	return append([]string{commandName(tokens[0])}, tokens[1:]...)
}

// commandCandidates 一段命令可能实际执行的命令（词序列，第一个词为命令名）。
// 去掉开头的变量赋值（FOO=1 cmd）与包装程序（sudo、env、nohup…）。包装程序的选项是否带参数无法静态确定
// （sudo -u root cmd 与 sudo -i cmd），两种解释都返回，任一命中即拦截。
func commandCandidates(tokens []string, depth int, budget *int) [][]string {
	// 共享的展开预算：构造的超长命令不会让候选数爆炸
	if *budget <= 0 {
		return nil
	}
	*budget--
	for len(tokens) > 0 && envAssignment.MatchString(tokens[0]) {
		tokens = tokens[1:]
	}
	if len(tokens) == 0 {
		return nil
	}
	name := commandName(tokens[0])
	self := append([]string{name}, tokens[1:]...)
	if !wrapperCommands[name] || depth > 6 {
		return [][]string{self}
	}
	out := [][]string{self}
	rest := tokens[1:]
	// 最多展开 8 个选项，防止构造的超长命令让候选数爆炸
	for opts := 0; len(rest) > 0 && strings.HasPrefix(rest[0], "-"); opts++ {
		if opts >= 8 {
			rest = rest[1:]
			continue
		}
		// 选项带一个参数的解释
		if len(rest) > 1 {
			out = append(out, commandCandidates(rest[2:], depth+1, budget)...)
		}
		rest = rest[1:]
	}
	if name == "timeout" && len(rest) > 1 {
		out = append(out, commandCandidates(rest[1:], depth+1, budget)...) // timeout 的时长参数
	}
	return append(out, commandCandidates(rest, depth+1, budget)...)
}

func commandSegments(cmd string) [][]string {
	var out [][]string
	for _, part := range segmentSep.Split(cmd, -1) {
		budget := 64
		out = append(out, commandCandidates(strings.Fields(part), 0, &budget)...)
	}
	return out
}

var shortFlags = regexp.MustCompile(`^-[A-Za-z]+$`)

// tokensMatch 命令名相同，且规则里其余每个词都出现在命令中（不论顺序）；
// 短选项拆开比较，rm -rf 能匹配 rm -fr、rm -r -f
func tokensMatch(rule, seg []string) bool {
	if len(rule) == 0 || len(seg) == 0 || rule[0] != seg[0] {
		return false
	}
	flags := map[rune]bool{}
	words := map[string]bool{}
	for _, t := range seg[1:] {
		words[t] = true
		if shortFlags.MatchString(t) {
			for _, c := range t[1:] {
				flags[c] = true
			}
		}
	}
	for _, t := range rule[1:] {
		if shortFlags.MatchString(t) {
			for _, c := range t[1:] {
				if !flags[c] {
					return false
				}
			}
			continue
		}
		if !words[t] {
			return false
		}
	}
	return true
}

func (c compiledRule) match(cmd string) bool {
	if c.re != nil {
		return c.re.MatchString(cmd)
	}
	for _, seg := range commandSegments(cmd) {
		if tokensMatch(c.tokens, seg) {
			return true
		}
	}
	return false
}

// Check 返回命令是否被拒绝及命中的规则。第一条命中的规则决定结果，均未命中时放行
func (g *CommandGuard) Check(cmd string) (bool, *model.CommandFilterRule) {
	action, rule := g.Decide(cmd)
	return action == model.CommandRuleReject, rule
}

// Decide 返回命令的处理方式（reject、review、alert，放行时为空串）及命中的规则。
// 命令复核不可用时，复核规则按拒绝处理（不放开限制）
func (g *CommandGuard) Decide(cmd string) (string, *model.CommandFilterRule) {
	if g == nil {
		return "", nil
	}
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return "", nil
	}
	for i := range g.rules {
		if !g.rules[i].match(cmd) {
			continue
		}
		action := g.rules[i].rule.Action
		switch {
		case action == model.CommandRuleReview && !g.reviewEnabled:
			action = model.CommandRuleReject
		case action == model.CommandRuleAllow:
			action = ""
		}
		return action, &g.rules[i].rule
	}
	return "", nil
}

// actionRank 两种来源（回显的行、键入的字符）结论不同时取最严格的
var actionRank = map[string]int{"": 0, model.CommandRuleAlert: 1, model.CommandRuleReview: 2, model.CommandRuleReject: 3}

// Verdict 一次输入的检查结果
type Verdict struct {
	// Action 为 reject：整次输入作废（改发 Ctrl+C）；
	// review：Input[:Hold] 照常转发，Hold 处的回车（一个字节）等待复核，之后的输入丢弃；
	// 为空：照常转发
	Action  string
	Command string
	Hold    int
	// Echoed 为 true 时 Command 取自终端回显（将要执行的内容），复核前还要等回显追上（见 SettleReview）；
	// Typed 为自上次回车以来键入的字符，与 Command 不同时一并给审批人看
	Echoed bool
	Typed  string
	// Alerts 命中告警规则、照常执行的命令
	Alerts []string
}

// Inspect 在用户输入转发给远端之前检查，返回被拒绝的命令（未拒绝时返回空串）。
//
// 输入中每个回车处都检查将要执行的那一行，两种来源任一命中即拒绝：
//   - 终端回显的当前行（Tab 补全、历史命令以最终显示为准），加上本次输入中回车之前尚未回显的内容；
//   - 自上次回车以来键入的字符（打字快于回显时，回显的当前行可能还不完整）。
//
// 全屏程序（vim 等）中的输入不检查。已知限制：用引号、变量、别名等改写命令可以绕开“命令”类型规则，
// 需要时用正则规则覆盖。
func (g *CommandGuard) Inspect(rec *term.CommandRecorder, input []byte) string {
	if v := g.Evaluate(rec, input); v.Action == model.CommandRuleReject {
		return v.Command
	}
	return ""
}

// Evaluate 与 Inspect 相同的检查，返回包括复核、告警在内的完整结论
func (g *CommandGuard) Evaluate(rec *term.CommandRecorder, input []byte) (v Verdict) {
	if g == nil || len(g.rules) == 0 {
		return Verdict{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	// 全屏程序（远端输出了备用屏幕序列）中回显的当前行不可信，但仍检查键入的内容：
	// 原实现在全屏模式下完全放行，执行一次 printf '\e[?1049h' 就能关掉过滤
	current, shell := rec.CurrentLine()
	var chunk []rune // 本次输入中、当前段尚未回显的内容
	first := true
	s := string(input)
	for i := 0; i < len(s); {
		c, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch {
		case c == 0x1b:
			g.edited = true
			// 跳过 ESC 序列（方向键、括号粘贴标记等）；遇到控制字符即停止，回车等不会被当作序列内容吞掉
			if i < len(s) && (s[i] == '[' || s[i] == 'O') {
				intro := s[i]
				i++
				for i < len(s) && s[i] >= 0x20 && (s[i] < 0x40 || s[i] > 0x7e) {
					i++
				}
				if i < len(s) && s[i] >= 0x40 && s[i] <= 0x7e {
					if s[i] == 'A' || s[i] == 'B' || (intro == '[' && s[i] == '~') {
						g.navigated = true // 上下方向键、翻页：调出历史命令
					}
					i++
				}
			}
		case c == '\r' || c == '\n' || c == 0x0f: // Ctrl+O 在 bash 中同样执行当前行
			if c == '\n' && i >= 2 && s[i-2] == '\r' {
				continue
			}
			// 回显可信时以回显为准（同样严格时取回显），键入的字符不反映光标移动、Ctrl+K/W/Y 等编辑
			echoTrusted := first && shell
			echoed := strings.TrimSpace(current + string(chunk))
			typed := strings.TrimSpace(string(g.typed))
			var candidates []string
			if echoTrusted {
				candidates = append(candidates, echoed)
			}
			candidates = append(candidates, typed)
			action, hit := "", ""
			for _, line := range candidates {
				if a, _ := g.Decide(line); actionRank[a] > actionRank[action] {
					action, hit = a, strings.TrimSpace(line)
				}
			}
			// 回显可能还没跟上（键入很快时，回车到达时最后几个字符的回显还在路上）：回显是键入内容的前缀、
			// 且这一行没有编辑或调出历史时，键入的内容就是将要执行的命令。否则拦截记录和告警里的命令不完整，告警也对不上命令记录
			if hit == echoed && echoed != typed && strings.HasPrefix(typed, echoed) && !g.edited && !g.navigated {
				hit = typed
			}
			switch action {
			case model.CommandRuleReject:
				g.reset()
				return Verdict{Action: action, Command: hit}
			case model.CommandRuleReview:
				typedExact := !g.edited && !g.navigated
				g.reset()
				// 审批人看到的必须是将要执行的内容：优先用回显；回显不可用时，只有键入的字符未经编辑才可信，否则拒绝
				switch {
				case echoTrusted && echoed != "":
					return Verdict{Action: action, Command: echoed, Hold: i - size, Alerts: v.Alerts, Echoed: true, Typed: typed}
				case typedExact && typed != "":
					return Verdict{Action: action, Command: typed, Hold: i - size, Alerts: v.Alerts}
				}
				return Verdict{Action: model.CommandRuleReject, Command: hit}
			case model.CommandRuleAlert:
				v.Alerts = append(v.Alerts, hit)
			}
			// 调出了历史命令，但回显里看不到内容（如 stty -echo）：无法确认将执行什么，按拒绝处理
			if first && shell && g.navigated && strings.TrimSpace(current+string(chunk)) == "" && strings.TrimSpace(string(g.typed)) == "" {
				g.reset()
				return Verdict{Action: model.CommandRuleReject, Command: "（关闭回显时调出的历史命令）"}
			}
			g.reset()
			chunk = chunk[:0]
			first = false
		case c == 0x03 || c == 0x15: // Ctrl+C、Ctrl+U 清空当前行
			g.reset()
			chunk = chunk[:0]
		case c == 0x10 || c == 0x0e || c == 0x12: // Ctrl+P、Ctrl+N、Ctrl+R：调出历史命令
			g.navigated = true
		case c < 0x20 && c != 0x7f && c != 0x08: // 其他控制键（Tab、Ctrl+A/E/K/W/Y 等）都可能改动当前行
			g.edited = true
		case c == 0x7f || c == 0x08:
			g.edited = true
			if len(g.typed) > 0 {
				g.typed = g.typed[:len(g.typed)-1]
			}
			if len(chunk) > 0 {
				chunk = chunk[:len(chunk)-1]
			}
		case c >= 0x20:
			if len(g.typed) < 8192 {
				g.typed = append(g.typed, c)
			}
			chunk = append(chunk, c)
		}
	}
	return v
}

func (g *CommandGuard) reset() {
	g.typed = g.typed[:0]
	g.navigated = false
	g.edited = false
}

// SettleReview 复核前确定将要执行的命令。命令取自回显时，等远端回显追上（最多 1 秒，连续 3 次读到相同内容即认为稳定），
// 以稳定后的回显为准；回显不可用、变成空行或命中拒绝规则时改为拒绝。返回的 Action 为 review 或 reject
func (g *CommandGuard) SettleReview(ctx context.Context, rec *term.CommandRecorder, v Verdict) Verdict {
	if !v.Echoed {
		return v
	}
	line, ok := rec.CurrentLine()
	stable := 0
	for deadline := time.Now().Add(time.Second); stable < 3 && time.Now().Before(deadline); {
		select {
		case <-ctx.Done():
			v.Action = model.CommandRuleReject
			return v
		case <-time.After(50 * time.Millisecond):
		}
		cur, sh := rec.CurrentLine()
		if cur == line && sh == ok {
			stable++
		} else {
			line, ok, stable = cur, sh, 0
		}
	}
	line = strings.TrimSpace(line)
	if !ok || line == "" {
		v.Action = model.CommandRuleReject
		return v
	}
	v.Command = line
	if a, _ := g.Decide(line); a == model.CommandRuleReject {
		v.Action = model.CommandRuleReject
	}
	if v.Typed == line {
		v.Typed = ""
	}
	return v
}

// ReviewedLineUnchanged 复核通过、发出回车之前确认回显里的当前行仍是审批过的命令
func ReviewedLineUnchanged(rec *term.CommandRecorder, v Verdict) bool {
	if !v.Echoed {
		return true
	}
	cur, ok := rec.CurrentLine()
	return ok && strings.TrimSpace(cur) == v.Command
}

// CommandBlockedNotice 命令被拦截时显示在用户终端里的提示
func CommandBlockedNotice(cmd string) string {
	if r := []rune(cmd); len(r) > 80 {
		cmd = string(r[:80]) + "…"
	}
	// cmd 也可能是「（关闭回显时调出的历史命令）」这类占位说明，一并翻译
	return "\r\n\x1b[1;31m" + i18n.Tf("命令已被拦截：%s（命中命令过滤规则）", i18n.T(cmd)) + "\x1b[0m\r\n"
}

func shortCommand(cmd string) string {
	if r := []rune(cmd); len(r) > 80 {
		return string(r[:80]) + "…"
	}
	return cmd
}

// CommandReviewWaitingNotice 命令等待复核时显示在用户终端里的提示；cancelable 为 true 时提示可按 Ctrl+C 取消
func CommandReviewWaitingNotice(cmd string, cancelable bool) string {
	msg := i18n.Tf("命令需要复核，正在等待审批：%s", shortCommand(cmd))
	if cancelable {
		msg += i18n.T("（按 Ctrl+C 取消）")
	}
	return "\r\n\x1b[1;33m" + msg + "\x1b[0m\r\n"
}

// CommandReviewResultNotice 复核结果的提示（通过：开始执行；其他：未执行）
func CommandReviewResultNotice(status string) string {
	switch status {
	case model.TicketApproved:
		return "\x1b[1;32m" + i18n.T("命令复核已通过，开始执行") + "\x1b[0m\r\n"
	case model.TicketRejected:
		return "\x1b[1;31m" + i18n.T("命令复核被驳回，未执行") + "\x1b[0m\r\n"
	case model.TicketTimeout:
		return "\x1b[1;31m" + i18n.T("命令复核超时，未执行") + "\x1b[0m\r\n"
	case model.TicketCanceled:
		return "\x1b[1;31m" + i18n.T("已取消，命令未执行") + "\x1b[0m\r\n"
	case ReviewNoApprover:
		return "\x1b[1;31m" + i18n.T("没有可用的审批人，命令未执行") + "\x1b[0m\r\n"
	case ReviewLineChanged:
		return "\x1b[1;31m" + i18n.T("命令行已变化，与审批内容不符，未执行") + "\x1b[0m\r\n"
	case ReviewBusy:
		return "\x1b[1;31m" + i18n.T("等待复核的命令过多，请等已提交的复核处理后再试") + "\x1b[0m\r\n"
	case ReviewRateLimited:
		return "\x1b[1;31m" + i18n.T("提交复核过于频繁，请稍后再试") + "\x1b[0m\r\n"
	case ReviewTooLong:
		return "\x1b[1;31m" + i18n.T("命令过长，审批人无法看到完整内容，未提交复核，命令未执行") + "\x1b[0m\r\n"
	}
	return "\x1b[1;31m" + i18n.T("命令复核失败，未执行") + "\x1b[0m\r\n"
}

// 复核结果之外的情况：没有可用的审批人（未创建工单）、审批通过但当前行已与审批内容不同、
// 等待中的复核过多、提交过于频繁（见 reserveCommandReview）
const (
	ReviewNoApprover  = "no_approver"
	ReviewLineChanged = "line_changed"
	ReviewBusy        = "review_busy"
	ReviewRateLimited = "review_rate"
	ReviewTooLong     = "review_too_long"
)

// CommandReviewMaxRunes 复核工单保存的命令长度上限，超过的命令不提交复核（数据库语句同样适用）
const CommandReviewMaxRunes = 4000

// ReviewRecordStatus 写入命令日志的复核结果：未完成复核的情况都记为驳回
func ReviewRecordStatus(st string) string {
	switch st {
	case model.TicketApproved, model.TicketRejected, model.TicketTimeout, model.TicketCanceled:
		return st
	}
	return model.TicketRejected
}
