// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"strings"
	"sync"
	"time"
	"unicode"

	"next-terminal/server/global/cache"
	"next-terminal/server/repository"

	"golang.org/x/text/unicode/norm"
)

// 锁定阈值取自系统设置 login-lock-count（同一来源 + 用户名，默认 5），
// 同一用户名跨来源的阈值为它的 4 倍（防止轮换来源 IP 暴力破解）；锁定时长取自 login-lock-minutes
func lockThreshold() int { return PropertyService.Int("login-lock-count", 5, 1, 100) }

func lockExpiration() time.Duration {
	return time.Duration(PropertyService.Int("login-lock-minutes", 5, 1, 24*60)) * time.Minute
}

// LoginGuard 统一 Web 登录与内置 sshd 登录的失败计数和锁定。
var LoginGuard = loginGuard{}

type loginGuard struct{}

// lockKey 锁定计数用的用户名：除大小写外，还忽略全角、重音、零宽字符和首尾空格的差别。
// 外部目录和 MySQL 可能把这些写法当作同一个账号，分开计数时换一种写法就能多试几次密码
func lockKey(username string) string {
	s := strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Mn, unicode.Cf) {
			return -1
		}
		return r
	}, norm.NFKD.String(username))
	return strings.TrimSpace(strings.ToLower(s))
}

func (loginGuard) ipUserKey(ip, username string) string {
	return "login-fail:" + ip + "|" + lockKey(username)
}

func (loginGuard) userKey(username string) string {
	return "login-fail-user:" + lockKey(username)
}

func (g loginGuard) count(key string) int {
	if v, ok := cache.LoginFailedKeyManager.Get(key); ok {
		if n, ok := v.(int); ok {
			return n
		}
	}
	return 0
}

// 按用户名的锁定只拦截近 30 天没有从该 IP 成功登录过的来源：否则任何人从多个 IP 反复输错密码，
// 就能让 admin 等账号无限期无法登录。
func (g loginGuard) userLocked(ip, username string) bool {
	if g.count(g.userKey(username)) < 4*lockThreshold() {
		return false
	}
	known, err := repository.LoginLogRepository.ExistSuccessSince(context.TODO(), username, ip, time.Now().AddDate(0, 0, -30))
	return err != nil || !known
}

// guardMu 让「检查是否锁定」和「计入失败」成为一步。原实现先检查、比对完密码再计数，
// 并发请求都能在第一次失败计入前通过检查，一个锁定窗口内可以尝试远超 5 次。
var guardMu sync.Mutex

// Begin 在校验密码之前调用：被锁定时返回 false；否则预先计入一次失败。
// 校验通过后调用 Reset（登录成功）或 Release（密码正确但本次没有完成登录）撤销这次计数。
func (g loginGuard) Begin(ip, username string) bool {
	if g.userLocked(ip, username) {
		return false
	}
	limit, exp := lockThreshold(), lockExpiration()
	guardMu.Lock()
	defer guardMu.Unlock()
	key := g.ipUserKey(ip, username)
	n := g.count(key)
	if n >= limit {
		return false
	}
	cache.LoginFailedKeyManager.Set(key, n+1, exp)
	userKey := g.userKey(username)
	cache.LoginFailedKeyManager.Set(userKey, g.count(userKey)+1, exp)
	return true
}

// Failures 返回该来源 + 用户名的累计失败次数（含 Begin 预先计入的本次）。
func (g loginGuard) Failures(ip, username string) int {
	return g.count(g.ipUserKey(ip, username))
}

func (g loginGuard) decrement(key string) {
	if n := g.count(key); n > 1 {
		cache.LoginFailedKeyManager.Set(key, n-1, lockExpiration())
	} else {
		cache.LoginFailedKeyManager.Delete(key)
	}
}

// Release 撤销 Begin 预先计入的一次失败（密码正确，但需要输入双因素码或账号已停用）。
func (g loginGuard) Release(ip, username string) {
	guardMu.Lock()
	defer guardMu.Unlock()
	g.decrement(g.ipUserKey(ip, username))
	g.decrement(g.userKey(username))
}

// Reset 登录成功后清除该来源 + 用户名的失败计数，并撤销 Begin 计入的本次。
func (g loginGuard) Reset(ip, username string) {
	guardMu.Lock()
	defer guardMu.Unlock()
	cache.LoginFailedKeyManager.Delete(g.ipUserKey(ip, username))
	g.decrement(g.userKey(username))
}
