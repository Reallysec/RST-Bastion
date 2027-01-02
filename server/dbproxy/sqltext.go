// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"next-terminal/server/common/nt"
)

const (
	// MaxStatementBytes 网页客户端单次提交的语句（脚本）长度上限
	MaxStatementBytes = 64 << 10
	// auditHeadBytes、auditTailBytes 审计记录里超长语句保留的开头与结尾字节数（另存全文的 SHA-256）
	auditHeadBytes = 6000
	auditTailBytes = 2000
)

// lexMode 影响词法的服务端设置：引号里的反斜杠是否转义下一个字符。
//   - MySQL：默认 ' 与 " 都转义；NO_BACKSLASH_ESCAPES 时都不转义；ANSI_QUOTES 时 " 是标识符（不转义）；
//   - PostgreSQL：standard_conforming_strings=on（默认）时 '...' 不转义，off 时转义；E'...' 总是转义。
//
// 代理不知道会话当前的设置（客户端可以随时修改，也可以经存储过程、角色默认值等修改），
// 过滤规则生效时对每种可能的设置都检查一遍，任一种设置下被拦截即拦截。
type lexMode struct {
	sqBackslash bool
	dqBackslash bool
}

func defaultMode(protocol string) lexMode {
	if protocol == nt.MySQL {
		return lexMode{sqBackslash: true, dqBackslash: true}
	}
	return lexMode{}
}

// lexModes 协议可能的全部词法设置，第一个是默认设置
func lexModes(protocol string) []lexMode {
	switch protocol {
	case nt.MySQL:
		return []lexMode{{true, true}, {false, false}, {true, false}}
	case nt.PostgreSQL:
		return []lexMode{{false, false}, {true, false}}
	}
	return []lexMode{{}}
}

// lexer 按协议与词法设置扫描 SQL。回调都可为空：
//   - semicolon：引号与注释之外的分号；
//   - comment：注释区间 [from,to)（MySQL 可执行注释 /*! 与 MariaDB /*M! 只把开头标记和结尾的 */ 作为注释，内容按语句处理）；
//   - quoted：字符串、引号标识符、PostgreSQL $tag$ 引用的区间 [from,to)。
//
// ambiguous 记录无法确定服务端如何理解的写法（见 scan），过滤规则生效时整条拒绝。
type lexer struct {
	protocol  string
	mode      lexMode
	semicolon func(i int)
	comment   func(from, to int)
	quoted    func(from, to int)
	ambiguous string
}

func (x *lexer) ambiguity(reason string) {
	if x.ambiguous == "" {
		x.ambiguous = reason
	}
}

// scan 扫描整段文本，返回不明确写法的说明（为空表示没有）
func (x *lexer) scan(s string) string {
	if strings.IndexByte(s, 0) >= 0 {
		x.ambiguity("语句中含有空字符")
	}
	x.scanFrom(s, 0, false)
	return x.ambiguous
}

// scanFrom 从 i 开始扫描；inExec 为 true 时在可执行注释内，遇到 */ 返回其后的位置
func (x *lexer) scanFrom(s string, i int, inExec bool) int {
	mysql := x.protocol == nt.MySQL
	pg := x.protocol == nt.PostgreSQL
	for i < len(s) {
		c := s[i]
		switch {
		case c == '\'':
			backslash := x.mode.sqBackslash
			if pg && i > 0 && (s[i-1] == 'E' || s[i-1] == 'e') && (i < 2 || !isIdentByte(s[i-2])) {
				backslash = true // E'...' 转义字符串
			}
			i = x.quote(s, i, c, backslash)
		case c == '"':
			i = x.quote(s, i, c, mysql && x.mode.dqBackslash)
		case mysql && c == '`':
			i = x.quote(s, i, c, false)
		case c == '-' && i+1 < len(s) && s[i+1] == '-':
			if mysql && i+2 < len(s) {
				// MySQL 的 -- 后面必须是空白或控制字符才是注释；其后是非 ASCII 字节时取决于连接字符集，不能确定
				n := s[i+2]
				if n >= 0x80 {
					x.ambiguity("-- 后面紧跟非 ASCII 字符")
				}
				if n > ' ' && n != 0x7f {
					i += 2
					continue
				}
			}
			i = x.lineComment(s, i, pg)
		case mysql && c == '#':
			i = x.lineComment(s, i, false)
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			if mysql {
				if n := execMarker(s[i:]); n > 0 {
					i = x.execComment(s, i, n)
					continue
				}
			}
			end := blockCommentEnd(s, i, pg)
			if x.comment != nil {
				x.comment(i, end)
			}
			i = end
		case inExec && c == '*' && i+1 < len(s) && s[i+1] == '/':
			return i + 2
		case pg && c == '$':
			tag, ok := dollarTag(s[i:])
			if !ok {
				i++
				continue
			}
			if i > 0 && isIdentByte(s[i-1]) {
				// 紧跟在标识符或数字后面：可能是标识符的一部分（a$b$），也可能是引用开始（1$b$），因服务器版本而异
				x.ambiguity("$ 紧跟在标识符或数字之后")
				i++
				continue
			}
			end := len(s)
			if j := strings.Index(s[i+len(tag):], tag); j >= 0 {
				end = i + len(tag) + j + len(tag)
			}
			if x.quoted != nil {
				x.quoted(i, end)
			}
			i = end
		case c == ';':
			if x.semicolon != nil {
				x.semicolon(i)
			}
			i++
		default:
			i++
		}
	}
	return len(s)
}

func (x *lexer) quote(s string, i int, q byte, backslash bool) int {
	end := skipQuoted(s, i, q, backslash)
	if x.quoted != nil {
		x.quoted(i, end)
	}
	return end
}

// lineComment -- 或 # 注释，到行尾结束（PostgreSQL 的 \r 也结束注释）
func (x *lexer) lineComment(s string, i int, crEnds bool) int {
	end := len(s)
	for j := i; j < len(s); j++ {
		if s[j] == '\n' || crEnds && s[j] == '\r' {
			end = j
			break
		}
	}
	if x.comment != nil {
		x.comment(i, end)
	}
	return end
}

// execComment MySQL /*!NNNNN ... */ 或 MariaDB /*M!NNNNN ... */：服务器把内容当作语句执行（版本号高于服务器时当作注释）。
// 内容按语句扫描；按语句扫描与按注释扫描（到第一个 */）结束的位置不同时无法确定，记为不明确。
func (x *lexer) execComment(s string, i, marker int) int {
	if x.comment != nil {
		x.comment(i, i+marker)
	}
	asComment := len(s)
	if j := strings.Index(s[i+marker:], "*/"); j >= 0 {
		asComment = i + marker + j + 2
	}
	end := x.scanFrom(s, i+marker, true)
	if end != asComment {
		x.ambiguity("可执行注释里的引号或注释跨过了 */")
	}
	if x.comment != nil && end >= 2 && strings.HasSuffix(s[:end], "*/") {
		x.comment(end-2, end)
	}
	return end
}

// execMarker 可执行注释开头标记（含版本号）的长度，不是可执行注释时为 0
func execMarker(s string) int {
	n := 0
	switch {
	case strings.HasPrefix(s, "/*!"):
		n = 3
	case strings.HasPrefix(s, "/*M!"):
		n = 4
	default:
		return 0
	}
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	return n
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
}

// skipQuoted 返回引号结束后的位置。两个连续引号表示引号本身；backslash 为 true 时反斜杠转义下一个字符。
func skipQuoted(s string, i int, q byte, backslash bool) int {
	for j := i + 1; j < len(s); j++ {
		switch {
		case backslash && s[j] == '\\':
			j++
		case s[j] == q:
			if j+1 < len(s) && s[j+1] == q {
				j++
				continue
			}
			return j + 1
		}
	}
	return len(s)
}

// blockCommentEnd /* */ 注释结束后的位置；PostgreSQL 的块注释可以嵌套
func blockCommentEnd(s string, i int, nested bool) int {
	depth := 0
	for j := i; j+1 < len(s); j++ {
		if s[j] == '/' && s[j+1] == '*' {
			if depth > 0 && !nested {
				j++
				continue
			}
			depth++
			j++
		} else if s[j] == '*' && s[j+1] == '/' {
			depth--
			j++
			if depth == 0 {
				return j + 1
			}
		}
	}
	return len(s)
}

// dollarTag 识别 $tag$ 或 $$ 开头的 PostgreSQL 引用
func dollarTag(s string) (string, bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", false
	}
	for j := 1; j < len(s); j++ {
		c := s[j]
		if c == '$' {
			return s[:j+1], true
		}
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80 || j > 1 && c >= '0' && c <= '9') {
			return "", false
		}
	}
	return "", false
}

// SplitStatements 按分号把脚本拆成多条语句（默认词法设置），跳过引号、注释里的分号。只含空白和注释的片段不返回。
func SplitStatements(protocol, text string) []string {
	segs, _ := splitMode(protocol, defaultMode(protocol), text)
	return segs
}

// splitMode 按指定词法设置拆分，同时返回不明确写法的说明
func splitMode(protocol string, m lexMode, text string) ([]string, string) {
	var out []string
	start := 0
	emit := func(end int) {
		seg := strings.TrimSpace(text[start:end])
		if seg != "" && normalizeMode(protocol, m, seg) != "" {
			out = append(out, seg)
		}
	}
	x := &lexer{protocol: protocol, mode: m, semicolon: func(i int) {
		emit(i)
		start = i + 1
	}}
	amb := x.scan(text)
	emit(len(text))
	return out, amb
}

// Normalize 用于规则匹配的规范形式（默认词法设置）：去掉注释、合并连续空白。
// MySQL 的可执行注释 /*!50000 ... */、/*M! ... */ 会被服务器执行，保留其中的内容。
func Normalize(protocol, stmt string) string {
	return normalizeMode(protocol, defaultMode(protocol), stmt)
}

func normalizeMode(protocol string, m lexMode, stmt string) string {
	return strings.Join(strings.Fields(withoutComments(protocol, m, stmt)), " ")
}

// withoutComments 去掉注释，其余原样保留。引号里的换行有意义（结束文本里的 -- 注释），取引号内容时用它
func withoutComments(protocol string, m lexMode, stmt string) string {
	var b strings.Builder
	last := 0
	x := &lexer{protocol: protocol, mode: m, comment: func(from, to int) {
		if from < last {
			return
		}
		b.WriteString(stmt[last:from])
		b.WriteByte(' ')
		last = to
	}}
	x.scan(stmt)
	b.WriteString(stmt[last:])
	return b.String()
}

// sqlView 一种词法设置下的语句：规范化后的各条语句
type sqlView struct {
	mode lexMode
	segs []string
}

// sqlViews 语句在各种可能的词法设置下拆分、规范化的结果（相同的结果只保留一份），以及不明确写法的说明
func sqlViews(protocol, stmt string) ([]sqlView, string) {
	var views []sqlView
	ambiguous := ""
	seen := map[string]bool{}
	for _, m := range lexModes(protocol) {
		segs, amb := splitMode(protocol, m, stmt)
		if ambiguous == "" {
			ambiguous = amb
		}
		norm := make([]string, len(segs))
		for i, s := range segs {
			norm[i] = normalizeMode(protocol, m, s)
		}
		key := strings.Join(norm, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		views = append(views, sqlView{mode: m, segs: norm})
	}
	return views, ambiguous
}

// sqlTokens 规范化语句中的词（大写）与括号、逗号；引号内容记为 "'"
func sqlTokens(protocol string, m lexMode, s string) []string {
	var quoted [][2]int
	x := &lexer{protocol: protocol, mode: m, quoted: func(from, to int) { quoted = append(quoted, [2]int{from, to}) }}
	x.scan(s)
	var out []string
	q := 0
	for i := 0; i < len(s); {
		if q < len(quoted) && i >= quoted[q][0] {
			// E'..'、U&'..' 之类的前缀已作为词输出，引号部分记为一个占位
			out = append(out, "'")
			i = quoted[q][1]
			q++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case isWordRune(r):
			j := i
			for j < len(s) && (q >= len(quoted) || j < quoted[q][0]) {
				r2, sz := utf8.DecodeRuneInString(s[j:])
				if !isWordRune(r2) {
					break
				}
				j += sz
			}
			out = append(out, strings.ToUpper(s[i:j]))
			i = j
		case r == '(' || r == ')' || r == ',':
			out = append(out, string(r))
			i += size
		default:
			i += size
		}
	}
	return out
}

// leadingWords 语句开头的若干个关键字（大写），跳过括号等标点，遇到引号停止
func leadingWords(s string, n int) []string {
	var out []string
	i := 0
	for len(out) < n && i < len(s) {
		r, size := utf8.DecodeRuneInString(s[i:])
		if !isWordRune(r) {
			if r == '\'' || r == '"' || r == '`' {
				break
			}
			i += size
			continue
		}
		j := i
		for j < len(s) {
			r2, sz := utf8.DecodeRuneInString(s[j:])
			if !isWordRune(r2) {
				break
			}
			j += sz
		}
		out = append(out, strings.ToUpper(s[i:j]))
		i = j
	}
	return out
}

func isWordRune(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// returnsRows MySQL 中按结果集读取的语句；其余语句按执行处理，返回影响的行数
func returnsRows(stmt string) bool {
	w := leadingWords(Normalize(nt.MySQL, stmt), 1)
	if len(w) == 0 {
		return false
	}
	switch w[0] {
	case "SELECT", "SHOW", "DESC", "DESCRIBE", "EXPLAIN", "WITH", "VALUES", "TABLE", "CALL", "HANDLER",
		"CHECK", "ANALYZE", "OPTIMIZE", "REPAIR", "CHECKSUM", "HELP", "XA":
		return true
	}
	return false
}

// truncateBytes 截断到不超过 n 个字节（不切开多字节字符）
func truncateBytes(s string, n int) (string, bool) {
	if len(s) <= n {
		return s, false
	}
	i := n
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i], true
}

// tailBytes 末尾不超过 n 个字节（不切开多字节字符）
func tailBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	i := len(s) - n
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:]
}

// sanitizeUTF8 把非 UTF-8 字节替换掉，避免写入数据库或 JSON 出错
func sanitizeUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return strings.ToValidUTF8(s, "�")
}
