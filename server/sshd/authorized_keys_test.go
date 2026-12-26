// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package sshd

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"next-terminal/server/config"

	gossh "golang.org/x/crypto/ssh"
)

func newPublicKey(t *testing.T) gossh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestFindAuthorizedKeyComment(t *testing.T) {
	old := config.GlobalCfg.Sshd
	t.Cleanup(func() { config.GlobalCfg.Sshd = old })

	alice, bare, other := newPublicKey(t), newPublicKey(t), newPublicKey(t)
	line := func(k gossh.PublicKey, comment string) string {
		return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(k))) + " " + comment
	}
	file := filepath.Join(t.TempDir(), "authorized_keys")
	body := strings.Join([]string{"# 注释", "", "这行不是公钥", "  " + line(alice, "alice") + "  ", line(bare, "")}, "\r\n")
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	config.GlobalCfg.Sshd = &config.Sshd{AuthorizedKeys: file}

	if c, ok := findAuthorizedKeyComment(alice); !ok || c != "alice" {
		t.Errorf("alice：%q %v", c, ok)
	}
	if c, ok := findAuthorizedKeyComment(bare); !ok || c != "" {
		t.Errorf("无注释：%q %v", c, ok)
	}
	if _, ok := findAuthorizedKeyComment(other); ok {
		t.Error("未登记的公钥不应匹配")
	}
	if _, ok := findAuthorizedKeyComment(nil); ok {
		t.Error("空公钥不应匹配")
	}
	for _, f := range []string{"", file + ".missing"} {
		config.GlobalCfg.Sshd = &config.Sshd{AuthorizedKeys: f}
		if _, ok := findAuthorizedKeyComment(alice); ok {
			t.Errorf("文件 %q 不应匹配", f)
		}
	}
}
