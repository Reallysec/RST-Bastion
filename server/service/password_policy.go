// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode"

	"next-terminal/server/common"
	"next-terminal/server/env"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

var PasswordPolicyService = new(passwordPolicyService)

type passwordPolicyService struct{}

// PasswordPolicy 密码策略，取自系统设置
type PasswordPolicy struct {
	MinLength   int  `json:"minLength"`
	CharClasses int  `json:"charClasses"` // 至少包含的字符类别数：大写、小写、数字、符号
	ExpireDays  int  `json:"expireDays"`  // 0 表示不过期
	History     int  `json:"history"`     // 不得与最近几次密码相同，0 表示不检查
	ForceChange bool `json:"forceChange"` // 新建或被管理员重置后首次登录必须改密
}

const maxPasswordLength = 100

func (passwordPolicyService) Load() PasswordPolicy {
	return PasswordPolicy{
		MinLength:   PropertyService.Int("password-min-length", 8, 8, maxPasswordLength),
		CharClasses: PropertyService.Int("password-char-classes", 1, 1, 4),
		ExpireDays:  PropertyService.Int("password-expire-days", 0, 0, 3650),
		History:     PropertyService.Int("password-history", 0, 0, 24),
		ForceChange: PropertyService.Bool("password-force-change"),
	}
}

func charClasses(pw string) int {
	var upper, lower, digit, symbol bool
	for _, r := range pw {
		switch {
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsLower(r):
			lower = true
		case unicode.IsDigit(r):
			digit = true
		default:
			symbol = true
		}
	}
	n := 0
	for _, b := range []bool{upper, lower, digit, symbol} {
		if b {
			n++
		}
	}
	return n
}

// Validate 按策略检查密码的长度与复杂度
func (p PasswordPolicy) Validate(pw string) error {
	if len(pw) > maxPasswordLength {
		return fmt.Errorf("密码不能超过 %d 位", maxPasswordLength)
	}
	if len([]rune(pw)) < p.MinLength {
		return fmt.Errorf("密码至少 %d 位", p.MinLength)
	}
	if charClasses(pw) < p.CharClasses {
		return fmt.Errorf("密码需包含大写字母、小写字母、数字、符号中的至少 %d 类", p.CharClasses)
	}
	return nil
}

// Expired 密码是否已超过有效期
func (p PasswordPolicy) Expired(user *model.User, now time.Time) bool {
	if p.ExpireDays <= 0 || user.PasswordChangedAt <= 0 {
		return false
	}
	return now.Sub(time.UnixMilli(user.PasswordChangedAt)) >= time.Duration(p.ExpireDays)*24*time.Hour
}

// MustChange 用户登录后是否必须先修改密码（被要求改密或密码已过期）。LDAP 等外部来源的用户不受本地密码策略约束。
func (s passwordPolicyService) MustChange(user *model.User) bool {
	if user.Source != "" && user.Source != "local" {
		return false
	}
	if user.MustChangePassword {
		return true
	}
	// 每个请求都会调用：只读有效期这一项配置
	p := PasswordPolicy{ExpireDays: PropertyService.Int("password-expire-days", 0, 0, 3650)}
	return p.Expired(user, time.Now())
}

// CheckHistory 新密码不能与当前密码及最近 n 次历史密码相同
func (s passwordPolicyService) CheckHistory(ctx context.Context, user *model.User, pw string, n int) error {
	if n <= 0 {
		return nil
	}
	if user.Password != "" && utils.Encoder.Match([]byte(user.Password), []byte(pw)) == nil {
		return errors.New("新密码不能与当前密码相同")
	}
	items, err := repository.PasswordHistoryRepository.FindRecent(ctx, user.ID, n)
	if err != nil {
		return err
	}
	for _, h := range items {
		if utils.Encoder.Match([]byte(h.Password), []byte(pw)) == nil {
			return fmt.Errorf("新密码不能与最近 %d 次使用过的密码相同", n)
		}
	}
	return nil
}

// Remember 把被替换掉的旧密码摘要记入历史，只保留最近 24 条
func (s passwordPolicyService) Remember(ctx context.Context, userId, oldHash string) {
	if oldHash == "" {
		return
	}
	if err := repository.PasswordHistoryRepository.Create(ctx, &model.PasswordHistory{ID: utils.UUID(), UserId: userId, Password: oldHash, Created: common.NowJsonTime()}); err != nil {
		log.Error("记录历史密码失败", log.NamedError("err", err))
		return
	}
	_ = repository.PasswordHistoryRepository.Prune(ctx, userId, 24)
}

// InitPasswordChangedAt 升级后首次启动：没有记录改密时间的用户从现在开始计算有效期，
// 而不是立即全部过期
func (s passwordPolicyService) InitPasswordChangedAt() error {
	return env.GetDB().Model(&model.User{}).Where("password_changed_at = 0 or password_changed_at is null").
		Update("password_changed_at", time.Now().UnixMilli()).Error
}

// SetPassword 设置新密码：旧密码记入历史，更新改密时间。mustChange 为 true 时下次登录必须再改密
func (s passwordPolicyService) SetPassword(ctx context.Context, user *model.User, plain string, mustChange bool) error {
	hash, err := utils.Encoder.Encode([]byte(plain))
	if err != nil {
		return err
	}
	if err := repository.UserRepository.UpdatePassword(ctx, user.ID, string(hash), time.Now().UnixMilli(), mustChange); err != nil {
		return err
	}
	s.Remember(ctx, user.ID, user.Password)
	return nil
}
