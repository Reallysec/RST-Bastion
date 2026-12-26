// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"testing"

	"next-terminal/server/common/term"
	"next-terminal/server/model"

	"golang.org/x/crypto/ssh"
)

func newHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestKnownHostTrustOnFirstUse(t *testing.T) {
	id := term.AssetHostKeyID("known-host-test")
	_ = KnownHostService.Reset(tctx, id)
	t.Cleanup(func() { _ = KnownHostService.Reset(tctx, id) })
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}
	first, other := newHostKey(t), newHostKey(t)
	cb := KnownHostService.Callback(id)

	if err := cb("127.0.0.1:22", addr, first); err != nil {
		t.Fatalf("first connection: %v", err)
	}
	if err := cb("127.0.0.1:22", addr, first); err != nil {
		t.Fatalf("same key: %v", err)
	}
	if err := cb("127.0.0.1:22", addr, other); !errors.Is(err, ErrHostKeyChanged) {
		t.Fatalf("changed key accepted: %v", err)
	}
	// 记录不一致的情况供管理员查看
	if known, _ := KnownHostService.Get(id); known.MismatchFingerprint != ssh.FingerprintSHA256(other) || known.MismatchCount != 1 || known.MismatchAt == nil {
		t.Fatalf("mismatch not recorded: %+v", known)
	}
	// 已记录时只协商同一种密钥；guacd 参数为 known_hosts 格式
	if algos := KnownHostService.Algorithms(id); len(algos) != 1 || algos[0] != ssh.KeyAlgoED25519 {
		t.Fatalf("algorithms = %v", algos)
	}
	if got := KnownHostService.GuacdHostKey(id, "10.0.0.5", 2222); !strings.HasPrefix(got, "[10.0.0.5]:2222 ssh-ed25519 ") {
		t.Fatalf("guacd host-key = %q", got)
	}
	if got := KnownHostService.GuacdHostKey(id, "10.0.0.5", 22); !strings.HasPrefix(got, "10.0.0.5 ssh-ed25519 ") {
		t.Fatalf("guacd host-key = %q", got)
	}
	// 重置后重新记录
	if err := KnownHostService.Reset(tctx, id); err != nil {
		t.Fatal(err)
	}
	if err := cb("127.0.0.1:22", addr, other); err != nil {
		t.Fatalf("after reset: %v", err)
	}
	if known, ok := KnownHostService.Get(id); !ok || known.Fingerprint != ssh.FingerprintSHA256(other) || known.MismatchFingerprint != "" {
		t.Fatalf("stored = %+v %v", known, ok)
	}
	if KnownHostService.GuacdHostKey(term.AssetHostKeyID("never-connected"), "10.0.0.5", 22) != "" {
		t.Fatal("host-key for unknown target")
	}
	if algos := KnownHostService.Algorithms(term.AssetHostKeyID("never-connected")); algos[0] != ssh.KeyAlgoECDSA256 {
		t.Fatalf("first-use algorithms = %v", algos)
	}
}

// 升级前记录的密钥（协商顺序未知）不交给 guacd；目标不再提供记录的密钥类型时按密钥变化处理
func TestKnownHostLegacyRecordAndMissingType(t *testing.T) {
	id := term.AssetHostKeyID("known-host-legacy-test")
	_ = KnownHostService.Reset(tctx, id)
	t.Cleanup(func() { _ = KnownHostService.Reset(tctx, id) })
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}
	if err := KnownHostService.Callback(id)("127.0.0.1:22", addr, newHostKey(t)); err != nil {
		t.Fatal(err)
	}
	if KnownHostService.GuacdHostKey(id, "10.0.0.5", 22) == "" {
		t.Fatal("new record not passed to guacd")
	}
	if err := tdb().Model(&model.KnownHost{}).Where("id = ?", id).Update("negotiation_version", 0).Error; err != nil {
		t.Fatal(err)
	}
	if got := KnownHostService.GuacdHostKey(id, "10.0.0.5", 22); got != "" {
		t.Fatalf("legacy record passed to guacd: %q", got)
	}

	cause := &ssh.AlgorithmNegotiationError{What: "host key"}
	if err := KnownHostService.KeyTypeMissing(id, "127.0.0.1:22", cause); !errors.Is(err, ErrHostKeyChanged) {
		t.Fatalf("missing key type = %v", err)
	}
	if known, _ := KnownHostService.Get(id); known.MismatchCount != 1 || known.MismatchAt == nil {
		t.Fatalf("missing key type not recorded: %+v", known)
	}
	if err := KnownHostService.KeyTypeMissing(term.AssetHostKeyID("never-connected"), "x:22", cause); err != cause {
		t.Fatalf("unknown target = %v", err)
	}
}
