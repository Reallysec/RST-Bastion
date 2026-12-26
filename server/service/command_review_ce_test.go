// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

//go:build !ee

package service

import "testing"

// 社区版不带命令复核的实现
func TestCommunityHasNoCommandReviewer(t *testing.T) {
	if commandReviewer != nil {
		t.Fatal("command reviewer registered in the community build")
	}
}
