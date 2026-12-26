// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package sshd

import (
	"slices"
	"testing"

	"next-terminal/server/model"
)

func TestSplitDirectLogin(t *testing.T) {
	for in, want := range map[string][2]string{
		"alice": {"alice", ""}, "alice@web": {"alice", "web"}, "alice@": {"alice", ""},
		"alice@a@b": {"alice", "a@b"}, "@web": {"", "web"}, "": {"", ""},
	} {
		u, a := splitDirectLogin(in)
		if u != want[0] || a != want[1] || loginUsername(in) != want[0] {
			t.Errorf("%q → %q %q", in, u, a)
		}
	}
}

func TestDirectAssetOf(t *testing.T) {
	ctx := newNativeFakeCtx("alice")
	if directAssetOf(ctx) != "" {
		t.Error("未指定资产时应为空")
	}
	ctx.SetValue(ctxDirectAsset, "web")
	if directAssetOf(ctx) != "web" {
		t.Error("没有取回资产名")
	}
}

func TestSortAssetsByName(t *testing.T) {
	in := []model.AssetForPage{{ID: "3", Name: "c"}, {ID: "1", Name: "a"}, {ID: "2a", Name: "b"}, {ID: "2b", Name: "b"}}
	sortAssetsByName(in)
	var ids []string
	for _, a := range in {
		ids = append(ids, a.ID)
	}
	if !slices.Equal(ids, []string{"1", "2a", "2b", "3"}) {
		t.Errorf("%v", ids)
	}
	sortAssetsByName(nil)
}
