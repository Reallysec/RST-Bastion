// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"path/filepath"
	"testing"

	"next-terminal/server/config"
)

func TestResolvePathConfinesToStorage(t *testing.T) {
	drive := t.TempDir()
	config.GlobalCfg = &config.Config{Guacd: &config.Guacd{Drive: drive}}
	root := filepath.Join(drive, "user-1")

	ok := map[string]string{
		"a.txt":        filepath.Join(root, "a.txt"),
		"/dir/b.txt":   filepath.Join(root, "dir", "b.txt"),
		"../../etc":    filepath.Join(root, "etc"), // 被钳制在根目录内
		"dir/../c.txt": filepath.Join(root, "c.txt"),
	}
	for in, want := range ok {
		got, err := StorageService.resolvePath("user-1", in, false)
		if err != nil || got != want {
			t.Errorf("resolvePath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}

	// 删除/重命名等操作不允许落到根目录本身
	for _, in := range []string{"", ".", "..", "/", "../", "a/.."} {
		if _, err := StorageService.resolvePath("user-1", in, false); err == nil {
			t.Errorf("resolvePath(%q, allowRoot=false) should fail", in)
		}
	}
	if p, err := StorageService.resolvePath("user-1", "..", true); err != nil || p != root {
		t.Errorf("resolvePath(.., allowRoot=true) = %q, %v; want root", p, err)
	}

	// storageId 不能包含路径分隔符或特殊目录
	for _, id := range []string{"", ".", "..", "../x", `a\b`, "a/b"} {
		if _, err := StorageService.resolvePath(id, "a.txt", false); err == nil {
			t.Errorf("storageId %q should be rejected", id)
		}
	}
}
