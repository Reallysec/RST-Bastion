// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package utils

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestSecretRoundTrip(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	a, err := EncryptString("p@ss", key)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := EncryptString("p@ss", key)
	if !strings.HasPrefix(a, "v2:") || a == b {
		t.Fatalf("expected v2 prefix and random nonce, got %q %q", a, b)
	}
	if got, err := DecryptString(a, key); err != nil || got != "p@ss" {
		t.Fatalf("DecryptString = %q, %v", got, err)
	}
	if _, err := DecryptString(a, []byte("another-key-another-key-another!")); err == nil {
		t.Fatal("wrong key must fail")
	}
	tampered := a[:len(a)-2] + "AA"
	if _, err := DecryptString(tampered, key); err == nil {
		t.Fatal("tampered ciphertext must fail")
	}
}

func TestSecretLegacyCompat(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	legacy, err := AesEncryptCBC([]byte("old-secret"), key)
	if err != nil {
		t.Fatal(err)
	}
	stored := base64.StdEncoding.EncodeToString(legacy)
	if !IsLegacySecret(stored) {
		t.Fatal("should be detected as legacy")
	}
	if got, err := DecryptString(stored, key); err != nil || got != "old-secret" {
		t.Fatalf("legacy DecryptString = %q, %v", got, err)
	}
	// 非法密文不应 panic
	for _, bad := range []string{"", "AAAA", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := DecryptString(bad, key); err == nil {
			t.Errorf("DecryptString(%q) should fail", bad)
		}
	}
}
