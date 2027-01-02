// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"next-terminal/server/utils"
)

// 并发登录不能绕过「同一来源 + 用户名 5 次」的限制
func TestLoginGuardBeginConcurrent(t *testing.T) {
	ip, user := "192.0.2.10", "guard-concurrent"
	var allowed int32
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if LoginGuard.Begin(ip, user) {
				atomic.AddInt32(&allowed, 1)
			}
		}()
	}
	wg.Wait()
	if int(allowed) != lockThreshold() {
		t.Fatalf("allowed %d attempts, want %d", allowed, lockThreshold())
	}
}

// 密码正确但未完成登录（需要双因素码）不计为失败；登录成功清零
func TestLoginGuardReleaseAndReset(t *testing.T) {
	ip, user := "192.0.2.11", "guard-release"
	for i := 0; i < 10; i++ {
		if !LoginGuard.Begin(ip, user) {
			t.Fatalf("attempt %d locked after releases", i)
		}
		LoginGuard.Release(ip, user)
	}
	if n := LoginGuard.Failures(ip, user); n != 0 {
		t.Fatalf("failures after releases = %d", n)
	}
	LoginGuard.Begin(ip, user)
	LoginGuard.Begin(ip, user)
	if n := LoginGuard.Failures(ip, user); n != 2 {
		t.Fatalf("failures = %d, want 2", n)
	}
	LoginGuard.Begin(ip, user)
	LoginGuard.Reset(ip, user)
	if n := LoginGuard.Failures(ip, user); n != 0 {
		t.Fatalf("failures after reset = %d", n)
	}
}

// 外部目录和 MySQL 可能把这些写法当作同一个账号，换一种写法不能多试几次密码
func TestLoginGuardLookAlikeNames(t *testing.T) {
	name, ip := "jose"+utils.UUID()[:8], "203.0.113.77"
	spell := []string{name, strings.ToUpper(name), "josé" + name[4:], "ｊｏｓｅ" + name[4:], "jo\u200bse" + name[4:], name + " ", "jòsë" + name[4:]}
	t.Cleanup(func() { LoginGuard.Reset(ip, name) })
	for i := 0; i < lockThreshold(); i++ {
		if !LoginGuard.Begin(ip, spell[i%len(spell)]) {
			t.Fatalf("第 %d 次就被锁定", i+1)
		}
	}
	for _, s := range spell {
		if LoginGuard.Begin(ip, s) {
			t.Errorf("锁定后换成 %q 还能继续试", s)
		}
	}
	if !LoginGuard.Begin(ip, "maria"+name[4:]) {
		t.Error("其他用户名也被锁定了")
	}
	LoginGuard.Reset(ip, "maria"+name[4:])
}
