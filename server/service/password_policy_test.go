// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"errors"
	"strings"
	"testing"
	"time"

	"next-terminal/server/env"
	"next-terminal/server/model"
)

func TestPasswordPolicyValidate(t *testing.T) {
	p := PasswordPolicy{MinLength: 10, CharClasses: 3}
	cases := map[string]bool{
		"short1A!":      false, // 太短
		"alllowercase1": false, // 只有两类
		"Lower1234567":  true,  // 大写+小写+数字
		"密码密码密码密码密码Aa1": true,  // 按字符计长度
	}
	for pw, ok := range cases {
		if err := p.Validate(pw); (err == nil) != ok {
			t.Errorf("Validate(%q) = %v, want ok=%v", pw, err, ok)
		}
	}
}

func TestPasswordPolicyExpired(t *testing.T) {
	now := time.Now()
	p := PasswordPolicy{ExpireDays: 90}
	if p.Expired(&model.User{PasswordChangedAt: now.AddDate(0, 0, -10).UnixMilli()}, now) {
		t.Fatal("10 days old password expired")
	}
	if !p.Expired(&model.User{PasswordChangedAt: now.AddDate(0, 0, -91).UnixMilli()}, now) {
		t.Fatal("91 days old password not expired")
	}
	if p.Expired(&model.User{}, now) {
		t.Fatal("unknown change time must not expire")
	}
	if (PasswordPolicy{}).Expired(&model.User{PasswordChangedAt: 1}, now) {
		t.Fatal("expiry disabled but expired")
	}
}

func TestPasswordChangeLogMasksSecrets(t *testing.T) {
	ctx := tctx
	user := testUser(t, "pwlog")
	PasswordChangeLogService.Record(ctx, PasswordChange{
		Category: model.PasswordLogCategoryUser, Action: model.PasswordLogSelf, TargetId: user.ID, TargetName: user.Username,
		Err: errors.New("密码 Hunter2!x 不符合要求"), Secrets: []string{"", "Hunter2!x"},
	})
	var logs []model.PasswordChangeLog
	if err := env.GetDB().Where("target_id = ?", user.ID).Find(&logs).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { env.GetDB().Where("target_id = ?", user.ID).Delete(&model.PasswordChangeLog{}) })
	if len(logs) != 1 || strings.Contains(logs[0].Reason, "Hunter2") || !strings.Contains(logs[0].Reason, "******") || logs[0].Success {
		t.Fatalf("logs = %+v", logs)
	}
}
