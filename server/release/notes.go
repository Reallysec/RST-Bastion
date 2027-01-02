// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package release

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Note is the release note of one version, as listed in latest.json
// (release_notes) and in the offline package (NotesFile).
type Note struct {
	Version     string    `json:"version"`
	PublishedAt time.Time `json:"published_at,omitzero"`
	NotesZh     string    `json:"notes_zh"`
	NotesEn     string    `json:"notes_en"`

	// One line each, for the website's changelog only.
	summaryZh, summaryEn string
}

const (
	// NotesFile is the notes file in an offline package, below its top directory.
	NotesFile = "release-notes.json"
	// MaxNotes bounds how many versions a manifest or package lists.
	MaxNotes = 30
	// MaxNotesSize bounds NotesFile.
	MaxNotesSize = 512 << 10
	// maxSummary is the website's limit, in characters.
	maxSummary = 200
)

//go:embed notes/*.md
var notesFS embed.FS

var embeddedNotes = sync.OnceValue(func() []Note {
	sub, err := fs.Sub(notesFS, "notes")
	if err != nil {
		return nil
	}
	notes, err := LoadNotes(sub)
	if err != nil { // TestEmbeddedNotes keeps this from happening
		return nil
	}
	return notes
})

// EmbeddedNotes returns the notes built into this binary, newest first.
func EmbeddedNotes() []Note { return embeddedNotes() }

var (
	noteFile      = regexp.MustCompile(`^(.+)\.(zh|en)\.md$`)
	notePublished = regexp.MustCompile(`^<!-- published: (\d{4}-\d{2}-\d{2}) -->\n`)
	noteSummary   = regexp.MustCompile(`^<!-- summary: (.*) -->[ \t]*\n`)
	noteHeadings  = map[string][]string{
		"zh": {"升级前请注意", "新增", "改进", "修复", "安全", "升级说明"},
		"en": {"Before you upgrade", "New", "Improvements", "Fixes", "Security", "Upgrade notes"},
	}
)

// LoadNotes reads <version>.zh.md and <version>.en.md from fsys, newest
// version first. Both languages and the fixed section titles are required;
// see notes/README.md.
func LoadNotes(fsys fs.FS) ([]Note, error) {
	files, err := fs.Glob(fsys, "*.md")
	if err != nil {
		return nil, err
	}
	byVersion := map[string]*Note{}
	for _, name := range files {
		m := noteFile.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		version, lang := m[1], m[2]
		if !IsRelease(version) {
			return nil, fmt.Errorf("%s: %q is not a version", name, version)
		}
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, err
		}
		n := byVersion[version]
		if n == nil {
			n = &Note{Version: version}
			byVersion[version] = n
		}
		text := strings.ReplaceAll(string(b), "\r\n", "\n")
		if p := notePublished.FindStringSubmatch(text); p != nil {
			if n.PublishedAt, err = time.Parse(time.DateOnly, p[1]); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			text = text[len(p[0]):]
		}
		var summary string
		if s := noteSummary.FindStringSubmatch(text); s != nil {
			summary = strings.TrimSpace(s[1])
			text = text[len(s[0]):]
		}
		text = strings.TrimSpace(text)
		if strings.Contains(text, "<!--") { // customers would see it
			return nil, fmt.Errorf("%s: only the publish date and then the summary may be comments, on the first lines without blank lines", name)
		}
		if err := checkHeadings(text, noteHeadings[lang]); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if lang == "zh" {
			n.NotesZh, n.summaryZh = text, summary
		} else {
			n.NotesEn, n.summaryEn = text, summary
		}
	}
	out := make([]Note, 0, len(byVersion))
	for _, n := range byVersion {
		if n.NotesZh == "" || n.NotesEn == "" {
			return nil, fmt.Errorf("%s: both .zh.md and .en.md are required", n.Version)
		}
		out = append(out, *n)
	}
	sortNotes(out)
	return out, nil
}

// checkHeadings requires the "## " titles to be known and in order.
func checkHeadings(text string, allowed []string) error {
	last := -1
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "#") {
			continue
		}
		i := slices.Index(allowed, strings.TrimPrefix(line, "## "))
		if i <= last {
			return fmt.Errorf("unexpected heading %q (want %s, in this order)", line, strings.Join(allowed, " / "))
		}
		last = i
	}
	if last < 0 && text != "" {
		return errors.New("no section heading")
	}
	return nil
}

func sortNotes(n []Note) {
	slices.SortStableFunc(n, func(a, b Note) int { return Compare(b.Version, a.Version) })
}

// NotesForRelease returns the notes to ship with version: its own and those
// of earlier versions. Every one needs a publish date.
func NotesForRelease(all []Note, version string) ([]Note, error) {
	out := slices.DeleteFunc(slices.Clone(all), func(n Note) bool { return Newer(n.Version, version) })
	sortNotes(out)
	if len(out) == 0 || out[0].Version != version {
		return nil, fmt.Errorf("no release notes for %s (server/release/notes)", version)
	}
	for _, s := range []string{out[0].summaryZh, out[0].summaryEn} { // versions up to 1.5.1 have none
		if s == "" || utf8.RuneCountInString(s) > maxSummary {
			return nil, fmt.Errorf("release notes of %s need a <!-- summary: … --> line of 1 to %d characters in both languages", version, maxSummary)
		}
	}
	out = out[:min(len(out), MaxNotes)]
	for _, n := range out {
		if n.PublishedAt.IsZero() {
			return nil, fmt.Errorf("release notes of %s have no publish date", n.Version)
		}
	}
	return out, nil
}

// NotesBetween returns the notes of every version after from, up to and
// including to, newest first. Earlier sets win when a version is listed
// twice; entries without a valid version are ignored. When from is not a
// release, only to itself is returned.
func NotesBetween(from, to string, sets ...[]Note) []Note {
	out := []Note{}
	seen := map[string]bool{}
	for _, set := range sets {
		for _, n := range set {
			if !IsRelease(n.Version) || seen[n.Version] || Compare(n.Version, to) > 0 {
				continue
			}
			if IsRelease(from) && Compare(n.Version, from) <= 0 || !IsRelease(from) && n.Version != to {
				continue
			}
			seen[n.Version] = true
			out = append(out, n)
		}
	}
	sortNotes(out)
	return out[:min(len(out), MaxNotes)]
}

// ParseNotes decodes NotesFile. The notes are only shown, so a file that
// does not parse counts as "no notes" instead of failing the upgrade.
func ParseNotes(b []byte) []Note {
	var out []Note
	if json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out[:min(len(out), MaxNotes)]
}
