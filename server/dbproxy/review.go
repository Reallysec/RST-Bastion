// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"next-terminal/server/common/nt"
	"next-terminal/server/model"
	"next-terminal/server/service"
)

// 命令过滤规则的复核（review）与告警（alert）动作，与 SSH 终端共用接收人、审批人与通知渠道：
//   - alert：放行，并通知接收人（见 service.CommandAlert），不需要授权；
//   - review：创建命令复核工单并等待结果，通过后才发送语句；驳回、超时、取消或没有审批人时拦截。
//     未开通「命令复核」时按拒绝处理，不放开限制。
//
// 审批人看到的就是将要发送的文本：去掉注释、合并引号外的空白（引号内原样保留），
// 在各种可能的服务端词法设置下结果必须一致，含控制字符或超过工单可显示长度时不提交复核、直接拦截。

func init() { ActionHook = ticketAction }

// 可在测试中替换
var (
	reviewAvailable = service.CommandReviewAvailable
	reviewCommand   = func(ctx context.Context, sessionId, userId, assetId, stmt string, started func(string)) string {
		return service.ReviewCommandFrom(ctx, service.ReviewSourceDatabase, sessionId, userId, assetId, stmt, "", started)
	}
	commandAlert    = service.CommandAlert
	stillAuthorised = service.SessionService.StillAuthorised
	markNotExecuted = service.MarkReviewNotExecuted
)

// reviewMaxRunes 复核工单保存的命令长度上限：更长的语句审批人看不全，不提交复核
const reviewMaxRunes = service.CommandReviewMaxRunes

func ticketAction(c ActionContext) ActionResult {
	switch c.Rule.Action {
	case model.CommandRuleAlert:
		go commandAlert(c.SessionId, c.UserId, c.AssetId, c.Statement)
		return ActionResult{Allow: true}
	case model.CommandRuleReview:
		if !reviewAvailable() {
			return ActionResult{Message: "语句需要复核，但「命令复核」未开通，已拦截", Review: model.TicketRejected}
		}
		ctx := c.Ctx
		if ctx == nil {
			ctx = context.Background()
		}
		ticketId := ""
		started := func(id string) {
			ticketId = id
			if c.Waiting != nil {
				c.Waiting(id, c.Statement)
			}
		}
		st := reviewCommand(ctx, c.SessionId, c.UserId, c.AssetId, c.Statement, started)
		if st == model.TicketApproved {
			// 审批可能持续几分钟：发送之前再确认等待没有被取消、授权仍然有效
			if reason, msg := afterApproval(ctx, c); reason != "" {
				if ticketId != "" {
					markNotExecuted(ticketId, reason)
				}
				return ActionResult{Message: msg, Review: model.TicketCanceled}
			}
			return ActionResult{Allow: true, Review: st}
		}
		if ctx.Err() != nil {
			st = model.TicketCanceled
		}
		return ActionResult{Message: reviewMessage(st), Review: service.ReviewRecordStatus(st)}
	}
	return ActionResult{}
}

func reviewMessage(st string) string {
	switch st {
	case model.TicketRejected:
		return "语句复核被驳回，未执行"
	case model.TicketTimeout:
		return "语句复核超时，未执行"
	case model.TicketCanceled:
		return "已取消，语句未执行"
	case service.ReviewNoApprover:
		return "没有可用的审批人，语句未执行"
	case service.ReviewBusy:
		return "等待复核的语句过多，请等已提交的复核处理后再试"
	case service.ReviewRateLimited:
		return "提交复核过于频繁，请稍后再试"
	case service.ReviewTooLong:
		return "语句过长，审批人无法看到完整内容，未提交复核，语句未执行"
	}
	return "语句复核失败，未执行"
}

var (
	errReviewAmbiguous = errors.New("语句写法依赖服务端设置，不能提交复核，已拦截")
	errReviewTooLong   = errors.New("语句过长，审批人无法完整查看，不能提交复核，已拦截")
	errReviewControl   = errors.New("语句含有控制字符，不能提交复核，已拦截")
	errReviewEmpty     = errors.New("语句为空，已拦截")
	errReviewInvisible = errors.New("语句的引号外含有不可见的空白或填充字符，不能提交复核，已拦截")
)

// reviewStatement 提交复核、通过后发送的语句文本，见文件开头的说明。Redis 命令没有注释，按原样提交
func reviewStatement(protocol, stmt string) (string, error) {
	text := stmt
	if protocol != nt.Redis {
		modes := lexModes(protocol)
		for i, m := range modes {
			t, ambiguous, invisible := stripComments(protocol, m, stmt)
			if ambiguous != "" {
				return "", errReviewAmbiguous
			}
			if invisible {
				return "", errReviewInvisible
			}
			if i == 0 {
				text = t
			} else if t != text {
				return "", errReviewAmbiguous
			}
		}
	}
	if strings.TrimSpace(text) == "" {
		return "", errReviewEmpty
	}
	if utf8.RuneCountInString(text) > reviewMaxRunes {
		return "", errReviewTooLong
	}
	if !utf8.ValidString(text) {
		return "", errReviewControl
	}
	for _, r := range text {
		if r == '\t' || r == '\n' {
			continue
		}
		// 控制字符与双向文本等格式字符会让审批人看到的内容与实际不同
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", errReviewControl
		}
	}
	return text, nil
}

// stripComments 去掉注释（MySQL 可执行注释保留内容、去掉标记），引号外的连续空白合并为一个空格，引号内原样保留。
// 注释按空白处理（与数据库一致），紧挨着的部分（如 x'41'、E'..'）保持紧挨
func stripComments(protocol string, m lexMode, stmt string) (text, ambiguous string, invisible bool) {
	type span struct {
		from, to int
		quoted   bool
	}
	var spans []span
	x := &lexer{protocol: protocol, mode: m,
		comment: func(from, to int) { spans = append(spans, span{from, to, false}) },
		quoted:  func(from, to int) { spans = append(spans, span{from, to, true}) },
	}
	x.scan(stmt)
	var b strings.Builder
	pending := false
	// PostgreSQL 的字符串续接：两个字符串常量之间只有含换行的空白（或注释）时连成一个，合并空白后含义改变
	prevQuoteTo := -1
	emit := func(s string) {
		if pending && b.Len() > 0 {
			b.WriteByte(' ')
		}
		pending = false
		b.WriteString(s)
	}
	code := func(s string) {
		for j := 0; j < len(s); j++ {
			if isSQLSpace(s[j]) {
				pending = true
				continue
			}
			if s[j] >= utf8.RuneSelf {
				if r, _ := utf8.DecodeRuneInString(s[j:]); invisibleRune(r) {
					invisible = true
				}
			}
			prevQuoteTo = -1
			emit(s[j : j+1])
		}
	}
	i := 0
	for _, sp := range spans {
		if sp.from < i {
			continue
		}
		code(stmt[i:sp.from])
		if sp.quoted {
			if protocol == nt.PostgreSQL && prevQuoteTo >= 0 && stmt[sp.from] == '\'' && strings.ContainsAny(stmt[prevQuoteTo:sp.from], "\n\r") && x.ambiguous == "" {
				x.ambiguous = "string continuation"
			}
			emit(stmt[sp.from:sp.to])
			prevQuoteTo = -1
			if stmt[sp.to-1] == '\'' {
				prevQuoteTo = sp.to
			}
		} else {
			pending = true
		}
		i = sp.to
	}
	code(stmt[i:])
	return b.String(), x.ambiguous, invisible
}

// invisibleRune 看起来像空白或什么都不显示的字符（不间断空格等 Unicode 空白、韩文填充字符）。
// 出现在引号外时，审批人看到的语句与数据库理解的可能不同
func invisibleRune(r rune) bool {
	switch r {
	case 0x3164, 0x115F, 0x1160, 0xFFA0:
		return true
	}
	return r != ' ' && unicode.In(r, unicode.Zs, unicode.Zl, unicode.Zp)
}

func isSQLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}

// afterApproval 复核通过后、发送之前的检查：等待是否已被取消（用户取消、客户端断开、会话结束），
// 授权（命令复核、资产授权）是否仍然有效。返回写在工单上的原因与给用户的说明，都通过时为空
func afterApproval(ctx context.Context, c ActionContext) (reason, message string) {
	switch {
	case ctx.Err() != nil:
		return "等待期间已取消或会话已结束", reviewMessage(model.TicketCanceled)
	case !reviewAvailable():
		return "「命令复核」授权已失效", "复核已通过，但「命令复核」授权已失效，语句未执行"
	case !stillAuthorised(c.SessionId):
		return "资产授权已失效", "复核已通过，但资产授权已失效，语句未执行"
	}
	return "", ""
}

var errPrepareReview = errors.New("通过 SQL 的 PREPARE 预备需要复核的语句不受支持（之后的 EXECUTE 无法对应到审批过的内容），已拦截；请直接执行语句")

// mysqlPrepareFrom MySQL 的 PREPARE name FROM '文本'（FROM @变量 是动态 SQL，见文档中规则看不到的内容）
var mysqlPrepareFrom = regexp.MustCompile("(?is)^\\s*PREPARE\\s*(?:`[^`]*`\\s*|\"[^\"]*\"\\s*|\\S+\\s+)FROM\\s*(.+?)\\s*;?\\s*$")

// sqlPrepareBodies SQL 的 PREPARE … FROM '文本' 里预备的语句。引号里反斜杠的含义取决于 sql_mode，两种写法各解一次。
// 注释从哪里开始同样取决于 sql_mode，每种设置各取一次。
// PostgreSQL 的 PREPARE … AS 由过滤器直接取出（见 commandSubjects），这里不处理
func sqlPrepareBodies(stmt string) []string {
	var out []string
	for _, mode := range lexModes(nt.MySQL) {
		for _, b := range prepareBodies(withoutComments(nt.MySQL, mode, stmt)) {
			if !slices.Contains(out, b) {
				out = append(out, b)
			}
		}
	}
	return out
}

// mysqlEscapes 反斜杠转义里有特殊含义的字符，其余的去掉反斜杠
var mysqlEscapes = map[byte]byte{'n': '\n', 'r': '\r', 't': '\t', 'b': '\b', '0': 0, 'Z': 26}

func prepareBodies(stmt string) []string {
	m := mysqlPrepareFrom.FindStringSubmatch(stmt)
	if m == nil {
		return nil
	}
	lit := m[1]
	if len(lit) < 2 || lit[0] != '\'' && lit[0] != '"' || lit[len(lit)-1] != lit[0] {
		return nil
	}
	q := lit[:1]
	inner := lit[1 : len(lit)-1]
	plain := strings.ReplaceAll(inner, q+q, q)
	var b strings.Builder
	for i := 0; i < len(inner); i++ {
		switch {
		case inner[i] == '\\' && i+1 < len(inner):
			i++
			if c, ok := mysqlEscapes[inner[i]]; ok {
				b.WriteByte(c)
			} else {
				b.WriteByte(inner[i])
			}
		case inner[i] == q[0] && i+1 < len(inner) && inner[i+1] == q[0]:
			i++
			b.WriteByte(q[0])
		default:
			b.WriteByte(inner[i])
		}
	}
	return []string{plain, b.String()}
}
