// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package license

import (
	"context"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"next-terminal/server/repository"
)

type fakeProvider struct{ s Status }

func (fakeProvider) Start() error                 { return nil }
func (f fakeProvider) Current() Status            { return f.s }
func (fakeProvider) Fingerprint() (string, error) { return "", nil }

// useLicense 换成一份含全部增强能力、上限 150 个资产的授权；mut 为 nil 时回到社区版
func useLicense(t *testing.T, mut func(s *Status)) {
	t.Helper()
	t.Cleanup(func() { provider = community{} })
	provider = community{}
	if mut == nil {
		return
	}
	s := Status{Edition: "professional", State: StateActive, Features: slices.Clone(EnhancedFeatures), MaxAssets: 150, MaxUsers: Unlimited, MaxNodes: 1}
	mut(&s)
	provider = fakeProvider{s}
}

func TestCommunityDefault(t *testing.T) {
	if err := Init(); err != nil {
		t.Fatal(err)
	}
	s := Current()
	if s.Edition != EditionCommunity || s.State != StateUnlicensed || s.Features == nil || len(s.Features) != 0 || s.MaxAssets != Unlimited || s.MaxUsers != Unlimited {
		t.Errorf("community: %+v", s)
	}
}

func TestStateHint(t *testing.T) {
	for want, s := range map[string]Status{
		"当前为社区版":     {Edition: EditionCommunity, State: StateUnlicensed},
		"当前为免费版":     {Edition: "free", State: StateUnlicensed},
		"当前授权已过期":    {Edition: "free", State: StateExpired},
		"当前授权未生效：原因": {Edition: "free", State: StateInvalid, Message: "原因"},
	} {
		if got := stateHint(s); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestSetProviderOnce(t *testing.T) {
	useLicense(t, func(*Status) {})
	defer func() {
		if recover() == nil {
			t.Error("second SetProvider: expected panic")
		}
	}()
	SetProvider(fakeProvider{})
}

func TestRequire(t *testing.T) {
	useLicense(t, nil)
	for _, f := range EnhancedFeatures {
		if err := Require(f); err == nil || !strings.Contains(err.Error(), "当前为社区版") {
			t.Errorf("community %s: %v", f, err)
		}
	}

	useLicense(t, func(*Status) {})
	for _, f := range EnhancedFeatures {
		if err := Require(f); err != nil {
			t.Errorf("professional %s: %v", f, err)
		}
	}

	useLicense(t, func(s *Status) { s.Features = []string{FeatureTickets} })
	if err := Require(FeatureTickets); err != nil {
		t.Errorf("tickets only: %v", err)
	}
	if err := Require(FeatureSSO); err == nil || !strings.Contains(err.Error(), "未包含") {
		t.Errorf("sso not included: %v", err)
	}
}

func TestCheckUserQuota(t *testing.T) {
	ctx := context.Background()
	n64, err := repository.UserRepository.CountEnabled(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n := int(n64)

	useLicense(t, nil) // 默认不限
	if err := CheckUserQuota(ctx); err != nil {
		t.Errorf("unlimited: %v", err)
	}
	useLicense(t, func(s *Status) { s.MaxUsers = n })
	if err := CheckUserQuota(ctx); err == nil {
		t.Error("at the cap: expected error")
	}
	useLicense(t, func(s *Status) { s.MaxUsers = n + 1 })
	if err := CheckUserQuota(ctx); err != nil {
		t.Errorf("below the cap: %v", err)
	}
}

// LockQuota 持有期间“计数 + 插入”不会交错，并发创建不会超出上限
func TestLockQuotaSerializesCheckAndInsert(t *testing.T) {
	const limit, workers = 5, 50
	var count int
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := LockQuota()
			defer unlock()
			if count < limit { // 检查
				n := count
				runtime.Gosched()
				count = n + 1 // 插入
			}
		}()
	}
	wg.Wait()
	if count != limit {
		t.Errorf("count = %d, want %d", count, limit)
	}
	unlock := LockQuota()
	unlock()
	unlock() // 重复调用不应 panic
	LockQuota()()
}
