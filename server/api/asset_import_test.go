// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import "testing"

func TestValidateImportRecord(t *testing.T) {
	ok := []string{"web-01", "ssh", "10.0.0.1", "22", "root", "pw", "", "", "desc"}
	cases := []struct {
		name   string
		record []string
		valid  bool
	}{
		{"valid", ok, true},
		{"valid with tags", append(append([]string{}, ok...), "a|b"), true},
		{"too few columns", ok[:8], false},
		{"empty name", []string{" ", "ssh", "10.0.0.1", "22", "", "", "", "", ""}, false},
		{"bad protocol", []string{"x", "ftp", "10.0.0.1", "21", "", "", "", "", ""}, false},
		{"empty host", []string{"x", "rdp", "", "3389", "", "", "", "", ""}, false},
		{"port not number", []string{"x", "ssh", "10.0.0.1", "abc", "", "", "", "", ""}, false},
		{"port out of range", []string{"x", "ssh", "10.0.0.1", "70000", "", "", "", "", ""}, false},
	}
	for _, c := range cases {
		if got := validateImportRecord(c.record) == ""; got != c.valid {
			t.Errorf("%s: valid=%v, want %v (%q)", c.name, got, c.valid, validateImportRecord(c.record))
		}
	}
}
