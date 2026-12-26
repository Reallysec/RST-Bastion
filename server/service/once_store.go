// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"errors"
	"sync"
	"time"
)

// maxPendingLogins 未完成的登录请求上限，防止匿名请求无限占用内存
const maxPendingLogins = 10000

// onceStore 带过期时间、只能取一次的随机键存储
type onceStore[T any] struct {
	mu    sync.Mutex
	ttl   time.Duration
	max   int
	now   func() time.Time
	items map[string]onceItem[T]
}

type onceItem[T any] struct {
	value   T
	expires time.Time
}

func newOnceStore[T any](ttl time.Duration, max int) *onceStore[T] {
	return &onceStore[T]{ttl: ttl, max: max, now: time.Now, items: map[string]onceItem[T]{}}
}

// Put 保存并返回随机键
func (s *onceStore[T]) Put(v T) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if len(s.items) >= s.max {
		for k, it := range s.items {
			if now.After(it.expires) {
				delete(s.items, k)
			}
		}
		if len(s.items) >= s.max {
			return "", errors.New("登录请求过多，请稍后再试")
		}
	}
	key := NewToken()
	s.items[key] = onceItem[T]{value: v, expires: now.Add(s.ttl)}
	return key, nil
}

// Take 取出并删除；不存在或已过期返回 false
func (s *onceStore[T]) Take(key string) (T, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var zero T
	it, ok := s.items[key]
	if !ok {
		return zero, false
	}
	delete(s.items, key)
	if s.now().After(it.expires) {
		return zero, false
	}
	return it.value, true
}
