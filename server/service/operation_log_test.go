// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"net/url"
	"strings"
	"testing"

	"next-terminal/server/i18n"
)

func TestMaskParams(t *testing.T) {
	body := `{"name":"web","password":"p@ss","nested":{"privateKey":"-----BEGIN","list":[{"mail-password":"x"}]},"fileContent":"abcdef","empty":""}`
	got := MaskParams("application/json", []byte(body), url.Values{"X-Auth-Token": {"tok"}, "ids": {"1,2"}})
	for _, leaked := range []string{"p@ss", "BEGIN", `"x"`, "abcdef", "tok"} {
		if strings.Contains(got, leaked) {
			t.Fatalf("secret %q leaked: %s", leaked, got)
		}
	}
	for _, want := range []string{`"name":"web"`, `"ids":"1,2"`, "6 字节"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %s", want, got)
		}
	}
	form := MaskParams("application/x-www-form-urlencoded", []byte("password=secret1&user=bob"), nil)
	if strings.Contains(form, "secret1") || !strings.Contains(form, "bob") {
		t.Fatalf("form masking: %s", form)
	}
	if long := MaskParams("application/json", []byte(`{"a":"`+strings.Repeat("中", 5000)+`"}`), nil); len(long) > maxParamsLen+8 {
		t.Fatalf("not truncated: %d", len(long))
	}
}

func TestOperationLogAction(t *testing.T) {
	if a := OperationLogService.Action("POST", "/assets"); a != "资产管理 / 新建" {
		t.Fatalf("POST /assets -> %q", a)
	}
	if a := OperationLogService.Action("POST", "/login-logs/:id/logout"); a != "登录日志 / 强制下线" {
		t.Fatalf("login logout -> %q", a)
	}
	if a := OperationLogService.Action("POST", "/account/change-password"); a != "个人中心 / 修改密码" {
		t.Fatalf("change-password -> %q", a)
	}
}

// 操作日志导出按系统语言输出操作名称：每个菜单名、个人中心操作都要有英文（见 server/i18n/en_menu.go）
func TestActionNamesHaveEnglish(t *testing.T) {
	i18n.SetLang("en")
	defer i18n.SetLang("zh")
	names := map[string]bool{}
	for _, m := range DefaultMenu {
		names[m.Name] = true
	}
	for _, a := range accountActions {
		for _, seg := range strings.Split(a, " / ") {
			names[seg] = true
		}
	}
	for n := range names {
		if i18n.T(n) == n {
			t.Errorf("缺少英文：%q", n)
		}
	}
}

func TestParamsText(t *testing.T) {
	defer i18n.SetLang("zh")
	s := `{"body":{"fileContent":"（6 字节）","note":"（文件上传）说明"},"x":"（文件上传）"}`
	i18n.SetLang("zh")
	if got := ParamsText(s); got != s {
		t.Fatalf("中文下应原样输出，得到 %s", got)
	}
	i18n.SetLang("en")
	// 只换整个字符串值；用户填的内容里带同样文字时不动
	want := `{"body":{"fileContent":"(6 bytes)","note":"（文件上传）说明"},"x":"(file upload)"}`
	if got := ParamsText(s); got != want {
		t.Fatalf("ParamsText = %s", got)
	}
}
