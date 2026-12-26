// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package i18n

import (
	"strings"
	"testing"
)

func TestPlaceholdersMatch(t *testing.T) {
	for zh, e := range en {
		if strings.Count(zh, "%") != strings.Count(e, "%") {
			t.Errorf("占位符个数不一致：%q → %q", zh, e)
		}
	}
}

func TestLang(t *testing.T) {
	defer SetLang("zh")

	SetLang("zh")
	if got := T("我的资产"); got != "我的资产" {
		t.Fatalf("中文下应原样输出，得到 %q", got)
	}

	SetLang("en")
	if got := T("我的资产"); got != "My assets" {
		t.Fatalf("T = %q", got)
	}
	if got := Tf("命令已被拦截：%s（命中命令过滤规则）", "rm -rf /"); got != "Command blocked: rm -rf / (matched a command filter rule)" {
		t.Fatalf("Tf = %q", got)
	}
	if got := T("词典里没有的"); got != "词典里没有的" {
		t.Fatalf("缺词条时应输出中文原文，得到 %q", got)
	}
	if got := Msg("读取命令过滤器失败：record not found"); got != "Failed to read the command filter: record not found" {
		t.Fatalf("Msg 前缀 = %q", got)
	}
	if got := Msg("非常抱歉，当前时段不允许您进行登录。"); got != "Sorry, you are not allowed to sign in at this time." {
		t.Fatalf("Msg 整句 = %q", got)
	}

	// 服务层格式化好的整句，参数里的中文再翻一次
	if got := Msg("录像目录所在磁盘剩余空间不足（512 MB），请清理历史录像或扩容后再接入"); got != "Not enough free disk space for recordings (512 MB). Clean up old recordings or expand the disk, then connect again" {
		t.Fatalf("Msg 带参数 = %q", got)
	}
	if got := Msg("「计划任务」需要专业版授权，当前授权未生效：授权已过期"); got != `"Scheduled jobs" requires a Professional license. The current license is not in effect: The license has expired` {
		t.Fatalf("Msg 嵌套 = %q", got)
	}
	// 取自前端词典的条目：英文里占位符顺序不同
	if got := Msg("命令过滤器「运维」的规则「rm」无效，未恢复：bad"); got != `Rule "rm" of command filter "运维" is invalid; not restored: bad` {
		t.Fatalf("Msg 换序 = %q", got)
	}
	// 「；」连起来的几句、Go 风格的「前缀: 错误」
	if got := Msg("授权已过期；读取命令过滤器失败: record not found"); got != "The license has expired; Failed to read the command filter: record not found" {
		t.Fatalf("Msg 多句 = %q", got)
	}
	if got := Msg("生产只读"); got != "生产只读" {
		t.Fatalf("用户数据不应翻译，得到 %q", got)
	}
	if got := Tf("资产「%v」存活状态检测完成，存活「%v」，耗时「%v」", "web-01", true, "1s"); got != `Asset "web-01": status check finished, reachable true. Took 1s` {
		t.Fatalf("Tf bool = %q", got)
	}

	SetLang("fr")
	if English() {
		t.Fatal("不认识的语言应按中文处理")
	}
}
