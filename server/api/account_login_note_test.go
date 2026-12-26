// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"next-terminal/server/common/nt"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	gocache "github.com/patrickmn/go-cache"
	"github.com/pquerna/otp/totp"
)

// 开了双因素的账号：第一步产生的登录日志说明（如外部账号跟随改名）暂存在服务端，第二步成功后写进成功登录日志，且不出现在响应里
func TestTotpLoginKeepsFirstStepNote(t *testing.T) {
	name := "totpnote" + service.NewToken()[:8]
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "test", AccountName: name})
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := utils.Encoder.Encode([]byte("Passw0rd!x"))
	user := model.User{ID: utils.UUID(), Username: name, Password: string(hash), Type: nt.TypeUser, Status: nt.StatusEnabled,
		Source: nt.SourceLocal, TOTPSecret: key.Secret(), PasswordChangedAt: time.Now().UnixMilli()}
	if err := repository.UserRepository.Create(tctx, &user); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.UserService.DeleteUserById(user.ID) })

	// 第一步：密码正确、未带验证码，要求双因素
	_, env := call(t, AccountApi{}.LoginEndpoint, http.MethodPost, "/login", `{"username":"`+name+`","password":"Passw0rd!x"}`)
	if env.Code != 100 {
		t.Fatalf("first step: %+v", env)
	}
	// 本地账号第一步不产生说明；这里模拟 LDAP 账号第一步跟随改名时暂存的说明
	const note = "外部账号已改名：old → " + "new"
	pendingLoginNotes.Set(user.ID, note, gocache.DefaultExpiration)

	code, _ := totp.GenerateCode(key.Secret(), time.Now())
	rec, env := call(t, AccountApi{}.LoginEndpoint, http.MethodPost, "/login", `{"username":"`+name+`","password":"Passw0rd!x","totp":"`+code+`"}`)
	if env.Code != 1 {
		t.Fatalf("second step: %+v", env)
	}
	if strings.Contains(rec.Body.String(), "改名") {
		t.Fatal("note leaked into the response")
	}
	if _, ok := pendingLoginNotes.Get(user.ID); ok {
		t.Fatal("pending note not consumed")
	}
	logs, _, err := repository.LoginLogRepository.Find(tctx, 1, 10, name, "", "1")
	if err != nil || len(logs) != 1 || logs[0].Reason != note {
		t.Fatalf("success log %+v %v", logs, err)
	}
}
