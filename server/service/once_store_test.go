// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"
	"time"
)

func TestOnceStoreSingleUseAndExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newOnceStore[string](time.Minute, 2)
	s.now = func() time.Time { return now }

	k, err := s.Put("v")
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := s.Take(k); !ok || v != "v" {
		t.Fatal("first take failed")
	}
	if _, ok := s.Take(k); ok {
		t.Fatal("key used twice")
	}

	k, _ = s.Put("late")
	now = now.Add(time.Minute + time.Second)
	if _, ok := s.Take(k); ok {
		t.Fatal("expired key accepted")
	}

	// 达到上限时先清理过期项，仍然满了就拒绝
	_, _ = s.Put("a")
	_, _ = s.Put("b")
	if _, err := s.Put("c"); err == nil {
		t.Fatal("store grew past its limit")
	}
	now = now.Add(2 * time.Minute)
	if _, err := s.Put("d"); err != nil {
		t.Fatalf("expired entries not purged: %v", err)
	}
	if _, ok := s.Take("unknown"); ok {
		t.Fatal("unknown key accepted")
	}
}
