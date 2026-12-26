// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"strings"
	"testing"

	"next-terminal/server/branding"
	"next-terminal/server/license"
)

func TestSourceURL(t *testing.T) {
	got := sourceURL()
	if license.Current().Edition != license.EditionCommunity {
		if got != "" {
			t.Fatalf("非社区版不应返回源码地址：%q", got)
		}
		return
	}
	if got != branding.SourceURL {
		t.Fatalf("dev 构建应指向仓库首页：%q", got)
	}
	old := branding.Release
	defer func() { branding.Release = old }()
	branding.Release = "1.4.0"
	if got := sourceURL(); !strings.HasSuffix(got, "/tree/v1.4.0") {
		t.Fatalf("应指向所运行版本的标签：%q", got)
	}
}
