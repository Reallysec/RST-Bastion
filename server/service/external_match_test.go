// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"strings"
	"testing"

	"next-terminal/server/common/nt"
	"next-terminal/server/env"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

// 外部登录按唯一标识认人：只差大小写或重音的标识是另一个人，不能登录、也不能改名已有账号
func TestExternalIDsDifferingInCase(t *testing.T) {
	setProps(t, map[string]interface{}{})
	tail := utils.UUID()[:8]
	for _, c := range []struct{ source, issuer, id, name, otherID, otherName string }{
		{nt.SourceOidc, "https://idp.example.test", "AbC" + tail, "alice" + tail, "aBc" + tail, "mallory" + tail},
		{nt.SourceRadius, "radius", "jose" + tail, "jose" + tail, "josé" + tail, "josé" + tail},
	} {
		first, err := ResolveExternalUser(ExternalIdentity{Source: c.source, Issuer: c.issuer, ID: c.id, Username: c.name}, true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { env.GetDB().Delete(&model.User{}, "id = ?", first.User.ID) })
		second, err := ResolveExternalUser(ExternalIdentity{Source: c.source, Issuer: c.issuer, ID: c.otherID, Username: c.otherName}, true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { env.GetDB().Delete(&model.User{}, "id = ?", second.User.ID) })
		if second.User.ID == first.User.ID {
			t.Errorf("%s：%s 登录成了 %s 的账号（改名 %v）", c.source, c.otherID, c.id, second.Renamed)
		}
		if u, _ := repository.UserRepository.FindById(tctx, first.User.ID); u.Username != c.name {
			t.Errorf("%s：账号被改名为 %s", c.source, u.Username)
		}
		// 本人再次登录：认得出，并能跟随改名
		again, err := ResolveExternalUser(ExternalIdentity{Source: c.source, Issuer: c.issuer, ID: c.id, Username: "new" + c.name}, true)
		if err != nil || again.User.ID != first.User.ID || !again.Renamed || !strings.HasPrefix(again.User.Username, "new") {
			t.Errorf("%s：改名后 %+v %v", c.source, again, err)
		}
	}
}
