// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

// Package i18n 翻译由服务端直接输出给用户的文字（内置 SSH 菜单、邮件、终端里的拦截提示）。
// 网页界面由浏览器端各自切换语言，不经过这里。
//
// 用法和前端一致：中文原文就是键，英文写在 en.go；系统语言是英文而词典里没有这一条时输出中文原文。
// en_menu.go、en_server.go 由前端词典生成（改了前端词典后在本目录执行 go generate），en.go 里已有的词条优先。
package i18n

//go:generate go run ./gen

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
)

// Property 系统语言配置项的名称，取值 zh / en
const Property = "system-language"

var english atomic.Bool

func init() {
	for _, m := range []map[string]string{enMenu, enServer} {
		for k, v := range m {
			if _, ok := en[k]; !ok {
				en[k] = v
			}
		}
	}
}

// SetLang 设置系统语言；启动时和管理员修改设置后调用。不认识的值按中文处理。
func SetLang(v string) { english.Store(v == "en") }

// English 当前系统语言是否为英文
func English() bool { return english.Load() }

// T 翻译固定文字
func T(zh string) string {
	if english.Load() {
		if s, ok := en[zh]; ok {
			return s
		}
	}
	return zh
}

// Tf 翻译带格式化参数的文字，键是 fmt 格式串本身（如 "已切换到 %s"）
func Tf(format string, args ...any) string {
	return fmt.Sprintf(T(format), args...)
}

var verb = regexp.MustCompile(`%[-+# 0]*\d*(\.\d+)?[vsdqf]`)

type template struct {
	re    *regexp.Regexp
	en    string // 参数统一换成 %s，因为匹配出来的都是字符串
	fixed int    // 去掉参数后的固定文字长度
}

func hanCount(s string) int {
	n := 0
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			n++
		}
	}
	return n
}

// 带 fmt 参数的键编成正则，匹配服务层已经格式化好的整句，如「录像目录所在磁盘剩余空间不足（512 MB）…」。
// 固定文字少于两个汉字的（如「%s秒」）太宽泛，不参与。init 合并完生成的词典后才能编，所以第一次用到时再编。
var templates = sync.OnceValue(func() []template {
	var out []template
	for zh, e := range en {
		if !verb.MatchString(zh) || hanCount(verb.ReplaceAllString(zh, "")) < 2 {
			continue
		}
		parts := verb.Split(zh, -1)
		for i := range parts {
			parts[i] = regexp.QuoteMeta(parts[i])
		}
		out = append(out, template{
			re:    regexp.MustCompile(`^(?s)` + strings.Join(parts, "(.+?)") + `$`),
			en:    verb.ReplaceAllString(e, "%s"), // 生成的 %[n]s 不在 verb 里，原样保留
			fixed: len(verb.ReplaceAllString(zh, "")),
		})
	}
	// 固定文字越多越具体，先匹配；map 遍历顺序随机，排序后结果才稳定
	sort.Slice(out, func(i, j int) bool { return out[i].fixed > out[j].fixed })
	return out
})

func whole(s string) (string, bool) {
	if v, ok := en[s]; ok {
		return v, true
	}
	for _, t := range templates() {
		if m := t.re.FindStringSubmatch(s); m != nil {
			args := make([]any, len(m)-1)
			for i, v := range m[1:] {
				args[i] = Msg(v) // 参数里还有中文（如功能名、嵌套的错误）时再翻一次
			}
			return fmt.Sprintf(t.en, args...), true
		}
	}
	return "", false
}

// Msg 翻译别处传来的提示（如服务层返回的错误），规则和前端 translateMessage 一致：整句匹配（含带参数的格式串）；
// 「固定前缀：详情」或 Go 的「固定前缀: 错误」翻译前缀，详情里还有中文时再翻一次；用「；」连起来的几句分别翻译。
func Msg(s string) string {
	if !english.Load() || hanCount(s) == 0 {
		return s
	}
	if v, ok := whole(s); ok {
		return v
	}
	parts := strings.Split(s, "；")
	for i, p := range parts {
		parts[i] = one(p)
	}
	return strings.Join(parts, "; ")
}

func one(s string) string {
	if v, ok := whole(s); ok {
		return v
	}
	for _, sep := range []string{"：", ": "} {
		for i := strings.Index(s, sep); i > 0; {
			head := s[:i]
			h, ok := whole(head)
			if !ok {
				h, ok = en[head+"："]
			}
			if ok {
				return strings.TrimRight(h, ":： ") + ": " + Msg(s[i+len(sep):])
			}
			j := strings.Index(s[i+len(sep):], sep)
			if j < 0 {
				break
			}
			i += len(sep) + j
		}
	}
	return s
}
