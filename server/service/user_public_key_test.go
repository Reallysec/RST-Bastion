// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"strings"
	"testing"

	"next-terminal/server/repository"

	"golang.org/x/crypto/ssh"
)

func TestUserPublicKeyPerUser(t *testing.T) {
	ctx := tctx
	key := newHostKey(t)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " alice@laptop"
	t.Cleanup(func() {
		_ = repository.UserPublicKeyRepository.DeleteByUserId(ctx, "pk-user-a")
		_ = repository.UserPublicKeyRepository.DeleteByUserId(ctx, "pk-user-b")
	})

	item, err := UserPublicKeyService.Add(ctx, "pk-user-a", "", line)
	if err != nil {
		t.Fatal(err)
	}
	if item.Name != "alice@laptop" || item.Fingerprint != ssh.FingerprintSHA256(key) {
		t.Fatalf("item = %+v", item)
	}
	// 同一用户不能重复登记；其他用户登记同一把公钥不影响原用户（全局唯一会被抢注锁死）
	if _, err := UserPublicKeyService.Add(ctx, "pk-user-a", "", line); err == nil {
		t.Fatal("duplicate key accepted")
	}
	if _, err := UserPublicKeyService.Add(ctx, "pk-user-b", "", line); err != nil {
		t.Fatalf("other user: %v", err)
	}
	if id, ok := UserPublicKeyService.Match("pk-user-a", key); !ok || id != item.ID {
		t.Fatalf("match = %s %v", id, ok)
	}
	if _, ok := UserPublicKeyService.Match("pk-user-c", key); ok {
		t.Fatal("matched a user who did not register the key")
	}
	if _, ok := UserPublicKeyService.Match("pk-user-a", newHostKey(t)); ok {
		t.Fatal("unknown key matched")
	}
	for _, bad := range []string{"not a key", line + "\n" + line, `command="sh" ` + line} {
		if _, err := UserPublicKeyService.Add(ctx, "pk-user-a", "", bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	// 只能删除自己的
	if err := UserPublicKeyService.Delete(ctx, "pk-user-b", item.ID); err == nil {
		t.Fatal("deleted another user's key")
	}
	if err := UserPublicKeyService.Delete(ctx, "pk-user-a", item.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := UserPublicKeyService.Match("pk-user-a", key); ok {
		t.Fatal("deleted key still matches")
	}
	if _, ok := UserPublicKeyService.Match("pk-user-b", key); !ok {
		t.Fatal("other user's copy removed")
	}
}
