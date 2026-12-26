// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"next-terminal/server/common/nt"
	"next-terminal/server/dto"
	"next-terminal/server/global/cache"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
	"github.com/pquerna/otp/totp"
)

// nativeIssue 以 user 的网页登录令牌调用签发接口
func nativeIssue(t *testing.T, user model.User, body string) envelope {
	t.Helper()
	token := "native-test-" + service.NewToken()[:16]
	cache.TokenManager.Set(token, dto.Authorization{Token: token, Type: nt.LoginToken, User: &user}, cache.NotRememberExpiration)
	t.Cleanup(func() { cache.TokenManager.Delete(token) })
	req := httptest.NewRequest("POST", "/worker/assets/x/native-token", strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	req.Header.Set(nt.Token, token)
	req.RemoteAddr = "192.0.2.150:40000"
	rec := httptest.NewRecorder()
	c := echo.New().NewContext(req, rec)
	c.SetParamNames("id")
	c.SetParamValues("asset-missing")
	if err := (NativeClientApi{}).IssueEndpoint(c); err != nil {
		t.Fatal(err)
	}
	var env envelope
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	return env
}

// 签发前按生成 API 令牌的规则做二次验证：需要多因素认证的账号必须通过任一已登记方式，
// 验证通过后才进入签发（测试环境没有启用内置 SSH，停在这项检查）；单点登录账号按网页登录的规则豁免
func TestNativeIssueRequiresStepUp(t *testing.T) {
	key, _ := totp.Generate(totp.GenerateOpts{Issuer: "test", AccountName: "native"})
	u := createLocalUser(t, "nativemfa", key.Secret())

	if env := nativeIssue(t, u, `{"protocol":"ssh"}`); env.Code == 1 || !strings.Contains(env.Message, "多因素认证") {
		t.Fatalf("issued without step-up: %+v", env)
	}
	if env := nativeIssue(t, u, `{"protocol":"ssh","mfa":{"method":"totp","code":"000000"}}`); env.Code == 1 || !strings.Contains(env.Message, "验证码") {
		t.Fatalf("wrong code accepted: %+v", env)
	}
	code, _ := totp.GenerateCode(key.Secret(), time.Now())
	if env := nativeIssue(t, u, `{"protocol":"ssh","mfa":{"method":"totp","code":"`+code+`"}}`); !strings.Contains(env.Message, "内置 SSH 服务未启用") {
		t.Fatalf("step-up passed but did not reach issuance: %+v", env)
	}

	sso := createLocalUser(t, "nativesso", key.Secret())
	if err := repository.UserRepository.Update(tctx, &model.User{ID: sso.ID, Source: nt.SourceOidc}); err != nil {
		t.Fatal(err)
	}
	sso.Source = nt.SourceOidc
	if env := nativeIssue(t, sso, `{"protocol":"ssh"}`); !strings.Contains(env.Message, "内置 SSH 服务未启用") {
		t.Fatalf("IdP-managed account asked for step-up: %+v", env)
	}
}
