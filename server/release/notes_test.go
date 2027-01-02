// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package release

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func versionsOf(notes []Note) string {
	var v []string
	for _, n := range notes {
		v = append(v, n.Version)
	}
	return strings.Join(v, " ")
}

func notesOf(versions ...string) []Note {
	var out []Note
	for _, v := range versions {
		out = append(out, Note{Version: v, NotesZh: v})
	}
	return out
}

// 编译进程序的说明必须能加载，否则 EmbeddedNotes 会是空的
func TestEmbeddedNotes(t *testing.T) {
	notes, err := LoadNotes(os.DirFS("notes"))
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) == 0 || !reflect.DeepEqual(notes, EmbeddedNotes()) {
		t.Fatalf("embedded notes = %+v", notes)
	}
}

func TestLoadNotes(t *testing.T) {
	zh := "<!-- published: 2026-12-24 -->\r\n<!-- summary: 一句话 -->\r\n## 升级前请注意\r\n\r\n- 先备份\r\n\r\n## 修复\r\n\r\n- 甲\r\n"
	files := func(kv ...string) fstest.MapFS {
		m := fstest.MapFS{"README.md": {Data: []byte("# 说明")}}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = &fstest.MapFile{Data: []byte(kv[i+1])}
		}
		return m
	}
	got, err := LoadNotes(files("1.9.0.zh.md", zh, "1.9.0.en.md", "<!-- summary: One line -->\n## Fixes\n\n- A\n", "1.10.0.zh.md", "<!-- summary: 乙 -->\n## 新增\n\n- 乙", "1.10.0.en.md", "<!-- summary: B -->\n## New\n\n- B"))
	if err != nil || versionsOf(got) != "1.10.0 1.9.0" {
		t.Fatalf("%v %+v", err, got)
	}
	want := Note{Version: "1.9.0", PublishedAt: time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC), NotesZh: "## 升级前请注意\n\n- 先备份\n\n## 修复\n\n- 甲", NotesEn: "## Fixes\n\n- A", summaryZh: "一句话", summaryEn: "One line"}
	if !reflect.DeepEqual(got[1], want) {
		t.Fatalf("%+v", got[1])
	}
	for name, f := range map[string]fstest.MapFS{
		"missing english":           files("1.0.0.zh.md", zh),
		"bad version":               files("latest.zh.md", zh, "latest.en.md", "## New\n\n- B"),
		"unknown heading":           files("1.0.0.zh.md", "## 其他\n\n- 甲", "1.0.0.en.md", "## New\n\n- B"),
		"wrong order":               files("1.0.0.zh.md", "## 修复\n\n- 甲\n\n## 新增\n\n- 乙", "1.0.0.en.md", "## New\n\n- B"),
		"blank line before summary": files("1.0.0.zh.md", "<!-- published: 2026-12-24 -->\n\n<!-- summary: 一句话 -->\n## 新增\n\n- 甲", "1.0.0.en.md", "## New\n\n- B"),
		"blank first line":          files("1.0.0.zh.md", zh, "1.0.0.en.md", "\n<!-- summary: One line -->\n## Fixes\n\n- A"),
		"text after summary":        files("1.0.0.zh.md", zh, "1.0.0.en.md", "<!-- summary: One line --> x\n## Fixes\n\n- A"),
		"no heading":                files("1.0.0.zh.md", "- 甲", "1.0.0.en.md", "## New\n\n- B"),
	} {
		if _, err := LoadNotes(f); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// 要发布的版本两份都要有摘要，不能是空的或太长
	for name, summary := range map[string]string{"missing": "", "empty": "<!-- summary:  -->\n", "too long": "<!-- summary: " + strings.Repeat("a", 201) + " -->\n"} {
		notes, err := LoadNotes(files("1.0.0.zh.md", zh, "1.0.0.en.md", summary+"## Fixes\n\n- A"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NotesForRelease(notes, "1.0.0"); err == nil || !strings.Contains(err.Error(), "summary") {
			t.Errorf("%s summary: %v", name, err)
		}
	}
	// 发布时必须有这个版本的说明和日期，不带更新的版本
	if _, err := NotesForRelease(got, "1.10.0"); err == nil {
		t.Error("note without a publish date accepted")
	}
	if _, err := NotesForRelease(got, "1.11.0"); err == nil {
		t.Error("release without notes accepted")
	}
	if out, err := NotesForRelease(got, "1.9.0"); err != nil || versionsOf(out) != "1.9.0" {
		t.Errorf("%v %+v", err, out)
	}
}

func TestNotesBetween(t *testing.T) {
	all := notesOf("1.2.0", "1.4.0", "1.10.0", "1.3.0", "junk")
	for _, c := range []struct{ from, to, want string }{
		{"1.2.0", "1.10.0", "1.10.0 1.4.0 1.3.0"},
		{"1.4.0-rc.1", "1.4.0", "1.4.0"},
		{"1.4.0", "1.4.0", ""},
		{"", "1.4.0", "1.4.0"},
		{"1.10.0", "1.2.0", ""},
	} {
		if got := versionsOf(NotesBetween(c.from, c.to, all)); got != c.want {
			t.Errorf("%s -> %s = %q, want %q", c.from, c.to, got, c.want)
		}
	}
	got := NotesBetween("1.2.0", "1.4.0", []Note{{Version: "1.4.0", NotesZh: "saved"}}, all)
	if versionsOf(got) != "1.4.0 1.3.0" || got[0].NotesZh != "saved" {
		t.Errorf("merged = %+v", got)
	}
}

// 清单里的 release_notes 只有约定的四个键
func TestNoteKeys(t *testing.T) {
	b, _ := json.Marshal(Note{Version: "1.0.0", PublishedAt: time.Unix(0, 0).UTC()})
	if string(b) != `{"version":"1.0.0","published_at":"1970-01-01T00:00:00Z","notes_zh":"","notes_en":""}` {
		t.Fatal(string(b))
	}
	if ParseNotes([]byte("{")) != nil {
		t.Fatal("broken notes file")
	}
}
