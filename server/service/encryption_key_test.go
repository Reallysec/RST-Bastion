// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"

	"next-terminal/server/config"
	"next-terminal/server/utils"
)

func TestKeyMatches(t *testing.T) {
	enc := func(key, plain string) string {
		s, err := utils.EncryptString(plain, config.DeriveEncryptionPassword(key))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	right, wrong := "right-key", "wrong-key"
	samples := []string{enc(right, "secret-a"), enc(right, "secret-b")}
	if !keyMatches(right, samples) {
		t.Fatal("correct key rejected")
	}
	if keyMatches(wrong, samples) {
		t.Fatal("wrong key accepted")
	}
	// 个别损坏的记录不阻止启动
	if !keyMatches(right, append([]string{"v2:corrupted"}, samples...)) {
		t.Fatal("one corrupted sample blocked the correct key")
	}
	if !keyMatches(wrong, nil) {
		t.Fatal("empty database must accept any key")
	}
}
