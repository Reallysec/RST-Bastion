// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"encoding/json"
	"net/http"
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
	"next-terminal/server/utils"

	"github.com/labstack/echo/v4"
	"github.com/pquerna/otp/totp"
)

// 平台密钥、短信和 RADIUS 密钥与 LDAP 绑定密码一样不回显，平台地址变了而密钥留空时拒绝保存
func TestCnAndMfaSecretsNeverReturned(t *testing.T) {
	setTestProps(t, map[string]interface{}{
		service.PropWecomCorpID: "ww1", service.PropWecomSecret: "wecom-secret-value",
		service.PropSmsAccessKey: "sms-secret-value", service.PropRadiusSecret: "radius-secret-value",
		service.PropFeishuAppSecret: "feishu-secret-value",
	})
	_, env := call(t, PropertyApi{}.PropertyGetEndpoint, http.MethodGet, "/properties", "")
	var props map[string]interface{}
	if err := json.Unmarshal(env.Data, &props); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{service.PropWecomSecret, service.PropSmsAccessKey, service.PropRadiusSecret, service.PropFeishuAppSecret} {
		if props[k] != "" || props[k+"Set"] != true {
			t.Errorf("%s = %v, set = %v", k, props[k], props[k+"Set"])
		}
	}
	if strings.Contains(string(env.Data), "secret-value") || strings.Contains(string(env.Data), "v2:") {
		t.Fatal("secret or its ciphertext returned to the browser")
	}
	_, env = call(t, PropertyApi{}.PropertyUpdateEndpoint, http.MethodPut, "/properties", `{"wecom-api-url":"https://attacker.example.org"}`)
	if env.Code == 1 {
		t.Fatalf("kept wecom secret sent to a new address: %+v", env)
	}
	_, env = call(t, PropertyApi{}.PropertyUpdateEndpoint, http.MethodPut, "/properties", `{"radius-server":"attacker.example.org:1812"}`)
	if env.Code == 1 {
		t.Fatalf("kept radius secret sent to a new server: %+v", env)
	}
}

// 测试环境没有授权：不能开启企业微信、钉钉、飞书登录
func TestEnableCnRequiresLicense(t *testing.T) {
	keys := []string{service.PropWecomEnable, service.PropDingtalkEnable, service.PropFeishuEnable}
	reset := map[string]interface{}{}
	for _, k := range keys {
		reset[k] = "false"
	}
	setTestProps(t, reset)
	for _, k := range keys {
		_, env := call(t, PropertyApi{}.PropertyUpdateEndpoint, http.MethodPut, "/properties", `{"`+k+`":"true"}`)
		if env.Code == 1 || !strings.Contains(env.Message, "专业版") {
			t.Fatalf("%s enabled without license: %+v", k, env)
		}
	}
	_, env := call(t, AccountApi{}.LoginOptionsEndpoint, http.MethodGet, "/login/options", "")
	if string(env.Data) != `{"passkey":false,"providers":[]}` {
		t.Fatalf("login options %s", env.Data)
	}
}

// 第一步返回凭据和可选方式；第二步凭据 + 验证码换取登录令牌；错误的验证码计入失败次数并写登录日志
func TestLoginMfaTicketFlow(t *testing.T) {
	name := "mfaflow" + service.NewToken()[:8]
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
	ip := "192.0.2.77"

	env := callIP(t, AccountApi{}.LoginEndpoint, "/login", `{"username":"`+name+`","password":"Passw0rd!x"}`, ip)
	var step struct {
		Ticket  string   `json:"ticket"`
		Methods []string `json:"methods"`
	}
	if env.Code != 100 || json.Unmarshal(env.Data, &step) != nil || len(step.Ticket) != 64 || len(step.Methods) != 1 || step.Methods[0] != "totp" {
		t.Fatalf("first step: %+v", env)
	}
	env = callIP(t, AccountApi{}.LoginMfaEndpoint, "/login/mfa", `{"ticket":"`+step.Ticket+`","method":"totp","code":"000000"}`, ip)
	if env.Code == 1 {
		t.Fatalf("wrong code accepted: %+v", env)
	}
	if logs := loginLogs(t, ip); len(logs) == 0 || !strings.Contains(logs[0].Reason, "多因素认证失败") {
		t.Fatalf("failure not logged: %+v", logs)
	}
	// 其他来源不能使用这张凭据
	code, _ := totp.GenerateCode(key.Secret(), time.Now())
	env = callIP(t, AccountApi{}.LoginMfaEndpoint, "/login/mfa", `{"ticket":"`+step.Ticket+`","method":"totp","code":"`+code+`"}`, "198.51.100.1")
	if env.Code == 1 {
		t.Fatalf("ticket used from another ip: %+v", env)
	}
	env = callIP(t, AccountApi{}.LoginMfaEndpoint, "/login/mfa", `{"ticket":"`+step.Ticket+`","method":"totp","code":"`+code+`"}`, ip)
	var ok struct {
		Token string `json:"token"`
	}
	if env.Code != 1 || json.Unmarshal(env.Data, &ok) != nil || ok.Token == "" {
		t.Fatalf("second step: %+v", env)
	}
	// 凭据已用过
	env = callIP(t, AccountApi{}.LoginMfaEndpoint, "/login/mfa", `{"ticket":"`+step.Ticket+`","method":"totp","code":"`+code+`"}`, ip)
	if env.Code == 1 {
		t.Fatalf("ticket reused: %+v", env)
	}
}

// 已有可用验证方式时，登记 / 删除通行密钥、修改 / 清除手机号要再通过一次第二因素；首次登记只要密码
func TestChangingMfaMethodsNeedsStepUp(t *testing.T) {
	key, _ := totp.Generate(totp.GenerateOpts{Issuer: "test", AccountName: "stepup"})
	u := createLocalUser(t, "chg", key.Secret())
	ip := "192.0.2.91"
	t.Cleanup(func() { service.LoginGuard.Reset(ip, u.Username) })
	pw := `"password":"Passw0rd!x"`
	cases := []struct {
		h    echo.HandlerFunc
		path string
		body string
	}{
		{AccountApi{}.PhoneCodeEndpoint, "/account/phone/code", `{"phone":"13900000001",` + pw},
		{AccountApi{}.PhoneEndpoint, "/account/phone", `{"phone":"",` + pw},
		{AccountApi{}.WebauthnRegisterBeginEndpoint, "/account/webauthn/register/begin", `{` + pw},
		{AccountApi{}.WebauthnDeleteEndpoint, "/account/webauthn/x/delete", `{` + pw},
	}
	for _, c := range cases {
		if env := asUser(t, c.h, &u, c.path, c.body+`}`, ip); env.Code == 1 || env.Message != "请先通过多因素认证" {
			t.Fatalf("%s without second factor: %+v", c.path, env)
		}
		if env := asUser(t, c.h, &u, c.path, c.body+`,"mfa":{"method":"totp","code":"000000"}}`, ip); env.Code == 1 || env.Message == "请先通过多因素认证" {
			t.Fatalf("%s with a wrong code: %+v", c.path, env)
		}
	}
	// 正确的第二因素通过身份核对后进入实际操作（清除手机号成功）
	code, _ := totp.GenerateCode(key.Secret(), time.Now())
	if env := asUser(t, AccountApi{}.PhoneEndpoint, &u, "/account/phone", `{"phone":"",`+pw+`,"mfa":{"method":"totp","code":"`+code+`"}}`, ip); env.Code != 1 {
		t.Fatalf("clear phone with second factor: %+v", env)
	}
	// 首次登记：没有任何可用方式时只要密码
	first := createLocalUser(t, "first", "")
	if env := asUser(t, AccountApi{}.PhoneEndpoint, &first, "/account/phone", `{"phone":"",`+pw+`}`, ip); env.Code != 1 {
		t.Fatalf("first enrolment with password only: %+v", env)
	}
}

// RADIUS 主认证与第二因素不能同时开启；通行密钥、企业微信等登录开启前必须先设置外部访问地址
func TestPropertyCombinationChecks(t *testing.T) {
	setTestProps(t, map[string]interface{}{service.PropMfaRadiusEnable: "false", service.PropRadiusPrimary: "true", service.PropExternalURL: ""})
	if msg := radiusRolesCheck(map[string]interface{}{service.PropMfaRadiusEnable: "true"}, repository.PropertyRepository.FindAllMap(tctx)); msg == "" {
		t.Fatal("radius primary and second factor enabled together")
	}
	if msg := radiusRolesCheck(map[string]interface{}{service.PropMfaRadiusEnable: "true", service.PropRadiusPrimary: "false"}, repository.PropertyRepository.FindAllMap(tctx)); msg != "" {
		t.Fatal(msg)
	}
	_, env := call(t, PropertyApi{}.PropertyUpdateEndpoint, http.MethodPut, "/properties", `{"mfa-radius-enable":"true"}`)
	if env.Code == 1 {
		t.Fatalf("saved both radius roles: %+v", env)
	}
	check := needExternalURL(service.PropMfaWebauthnEnable)
	current := repository.PropertyRepository.FindAllMap(tctx)
	if check(map[string]interface{}{service.PropMfaWebauthnEnable: "true"}, current) == "" {
		t.Fatal("passkeys enabled without external url")
	}
	if check(map[string]interface{}{service.PropMfaWebauthnEnable: "true", service.PropExternalURL: "https://bastion.example.com"}, current) != "" {
		t.Fatal("passkeys refused with external url in the same request")
	}
	if check(map[string]interface{}{service.PropMfaWebauthnEnable: "false"}, current) != "" {
		t.Fatal("disabling refused")
	}
	_, env = call(t, PropertyApi{}.PropertyUpdateEndpoint, http.MethodPut, "/properties", `{"enable-feishu":"true"}`)
	if env.Code == 1 || !strings.Contains(env.Message, "外部访问地址") && !strings.Contains(env.Message, "授权") {
		t.Fatalf("feishu enabled without external url: %+v", env)
	}
}

// 管理员修改用户手机号单独写一条操作日志（号码打码）
func TestAdminPhoneChangeIsLogged(t *testing.T) {
	admin := createLocalUser(t, "opadm", "")
	target := createLocalUser(t, "optgt", "")
	token := "test-" + service.NewToken()
	cache.TokenManager.Set(token, dto.Authorization{Token: token, Type: nt.LoginToken, User: &admin}, time.Minute)
	t.Cleanup(func() { cache.TokenManager.Delete(token) })
	req := httptest.NewRequest(http.MethodPut, "/users/"+target.ID, strings.NewReader(`{"phone":"13912345678"}`)).WithContext(tctx)
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	req.Header.Set(nt.Token, token)
	rec := httptest.NewRecorder()
	ctx := echo.New().NewContext(req, rec)
	ctx.SetPath("/users/:id")
	ctx.SetParamNames("id")
	ctx.SetParamValues(target.ID)
	service.OperationLogService.Start()
	if err := (UserApi{}).UpdateEndpoint(ctx); err != nil {
		t.Fatal(err)
	}
	var got *model.OperationLog
	for i := 0; i < 50 && got == nil; i++ {
		logs, _, _ := repository.OperationLogRepository.Find(tctx, 1, 10, repository.OperationLogQuery{Username: admin.Username})
		if len(logs) > 0 {
			got = &logs[0]
		} else {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if got == nil || got.Action != "用户管理 / 修改手机号" || got.Username != admin.Username ||
		!strings.Contains(got.Params, target.Username) || strings.Contains(got.Params, "13912345678") {
		t.Fatalf("operation log %+v (%s)", got, rec.Body.String())
	}
}
