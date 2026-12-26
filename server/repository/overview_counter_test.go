// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"testing"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/model"
	"next-terminal/server/utils"
)

// 控制面板趋势：凌晨的记录算在当天（SQLite 的 date() 会先换算成 UTC），活跃用户按天去重
func TestLoginLogDateCounters(t *testing.T) {
	ctx := tctx
	db := LoginLogRepository.GetDB(ctx)
	if err := db.Where("1 = 1").Delete(&model.LoginLog{}).Error; err != nil {
		t.Fatal(err)
	}

	cst := time.FixedZone("CST", 8*3600)
	day := time.Date(2030, 5, 10, 0, 0, 0, 0, cst)
	logs := []struct {
		user  string
		at    time.Time
		state string
	}{
		{"alice", day.Add(1*time.Hour + 30*time.Minute), "1"}, // 本地 01:30，UTC 是前一天
		{"alice", day.Add(10 * time.Hour), "1"},
		{"bob", day.Add(23 * time.Hour), "1"},
		{"mallory", day.Add(12 * time.Hour), "0"}, // 登录失败：计入登录次数，不算活跃用户
		{"bob", day.Add(-1 * time.Hour), "1"},     // 前一天 23:00
	}
	for _, l := range logs {
		item := model.LoginLog{ID: utils.UUID(), Username: l.user, LoginTime: common.NewJsonTime(l.at), State: l.state}
		if err := LoginLogRepository.Create(ctx, &item); err != nil {
			t.Fatal(err)
		}
	}

	since := day.AddDate(0, 0, -1)
	logins, err := LoginLogRepository.CountWithGroupByLoginTime(ctx, since)
	if err != nil {
		t.Fatal(err)
	}
	users, err := LoginLogRepository.CountWithGroupByLoginTimeAndUsername(ctx, since)
	if err != nil {
		t.Fatal(err)
	}

	loginByDay, userByDay := map[string]uint64{}, map[string]uint64{}
	for _, c := range logins {
		loginByDay[c.Date] = c.Value
	}
	for _, c := range users {
		userByDay[c.Date] = c.Value
	}

	if loginByDay["2030-05-10"] != 4 || loginByDay["2030-05-09"] != 1 {
		t.Errorf("logins by day = %v, want 2030-05-10:4 2030-05-09:1", loginByDay)
	}
	if userByDay["2030-05-10"] != 2 || userByDay["2030-05-09"] != 1 {
		t.Errorf("active users by day = %v, want 2030-05-10:2 2030-05-09:1", userByDay)
	}
}
