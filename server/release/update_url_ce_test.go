// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

//go:build !ee

package release

import "testing"

func TestDefaultUpdateURLCommunityChecksOff(t *testing.T) {
	if DefaultUpdateURL != "" {
		t.Fatalf("DefaultUpdateURL = %q", DefaultUpdateURL)
	}
}
