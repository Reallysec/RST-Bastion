// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"errors"
	"strings"
	"testing"

	"next-terminal/server/config"
	"next-terminal/server/model"
	"next-terminal/server/utils"

	"gorm.io/gorm"
)

func matchUser(t *testing.T, u model.User) model.User {
	t.Helper()
	u.ID = utils.UUID()
	if err := tdb().Create(&u).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tdb().Delete(&model.User{}, "id = ?", u.ID) })
	return u
}

// 锁定按输入的名称计数：除大小写外，别的写法都不能找到账号（MySQL 的排序规则会把它们当作相同）
func TestFindByUsernameRejectsOtherSpellings(t *testing.T) {
	name := "ann" + utils.UUID()[:8]
	u := matchUser(t, model.User{Username: name})
	if got, err := UserRepository.FindByUsername(tctx, name); err != nil || got.ID != u.ID {
		t.Fatalf("%q %v", got.ID, err)
	}
	for _, other := range []string{strings.Replace(name, "a", "á", 1), strings.Replace(name, "a", "ａ", 1), "a\u200b" + name[1:], name + " "} {
		if got, err := UserRepository.FindByUsername(tctx, other); !errors.Is(err, gorm.ErrRecordNotFound) || got.ID != "" {
			t.Errorf("%q：%q %v", other, got.ID, err)
		}
	}
	// 大小写不同的写法：MySQL 一直可以登录，SQLite 一直不行，都保持不变
	got, err := UserRepository.FindByUsername(tctx, strings.ToUpper(name))
	if config.GlobalCfg.DB == "mysql" && (err != nil || got.ID != u.ID) || config.GlobalCfg.DB != "mysql" && !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Errorf("大写：%q %v", got.ID, err)
	}
}

// 数据里已有只差重音或大小写的账号时，各自都能登录自己的账号
func TestFindByUsernamePrefersExact(t *testing.T) {
	tail := "se" + utils.UUID()[:8]
	for _, name := range []string{"jo" + tail, "jó" + tail, "JO" + tail} {
		matchUser(t, model.User{Username: name})
	}
	for _, name := range []string{"jo" + tail, "jó" + tail, "JO" + tail} {
		if got, err := UserRepository.FindByUsername(tctx, name); err != nil || got.Username != name {
			t.Errorf("%s：%q %v", name, got.Username, err)
		}
	}
}

func TestFindByExternalIsExact(t *testing.T) {
	id := "AbC" + utils.UUID()
	const issuer = "https://idp.example.test"
	u := matchUser(t, model.User{Username: "x" + utils.UUID()[:8], Source: "oidc", ExternalIssuer: issuer, ExternalID: id})
	if got, err := UserRepository.FindByExternal(tctx, "oidc", issuer, id); err != nil || got.ID != u.ID {
		t.Fatalf("%q %v", got.ID, err)
	}
	if got, err := UserRepository.FindByExternal(tctx, "oidc", issuer, strings.ToLower(id)); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Errorf("只差大小写的 ID 找到了 %q %v", got.ID, err)
	}
	other := matchUser(t, model.User{Username: "y" + utils.UUID()[:8], Source: "oidc", ExternalIssuer: issuer, ExternalID: strings.ToLower(id)})
	for _, want := range []model.User{u, other} {
		if got, err := UserRepository.FindByExternal(tctx, "oidc", issuer, want.ExternalID); err != nil || got.ID != want.ID {
			t.Errorf("%s：%q %v", want.ExternalID, got.ID, err)
		}
	}
}
