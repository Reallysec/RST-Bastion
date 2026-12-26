// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"next-terminal/server/config"
	"next-terminal/server/dto"
	"next-terminal/server/model"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
	gocache "github.com/patrickmn/go-cache"
)

// 多因素认证：登录第二步（短信、RADIUS、身份验证器、通行密钥）、通行密钥免密登录、个人中心登记、二次验证。
// 策略见 service/mfa.go。

// mfaProofRequest 第二因素
type mfaProofRequest struct {
	Method    string          `json:"method"`
	Code      string          `json:"code"`
	Assertion json.RawMessage `json:"assertion"`
}

func (r mfaProofRequest) proof() service.MfaProof {
	return service.MfaProof{Method: r.Method, Code: r.Code, Assertion: r.Assertion}
}

var mfaMethodNames = map[string]string{
	service.MfaTOTP: "身份验证器", service.MfaSMS: "短信", service.MfaRadius: "RADIUS", service.MfaWebauthn: "通行密钥",
}

// requestOrigin 本次请求的来源（未设置外部访问地址时用作通行密钥的 RP）
func requestOrigin(c echo.Context) string {
	return RequestScheme(c) + "://" + c.Request().Host
}

// mfaChallenge 密码校验通过，签发等待第二因素的凭据：code 100，data 里是凭据、可选方式和打码后的手机号
func (api AccountApi) mfaChallenge(c echo.Context, user *model.User, login dto.LoginAccount, note string) error {
	ticket, err := service.MfaService.NewTicket(user, login.Username, login.Remember, note, c.RealIP())
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	methods := service.MfaService.Methods(user)
	data := maps.Map{"ticket": ticket, "methods": methods}
	if slices.Contains(methods, service.MfaSMS) {
		data["phone"] = service.MaskPhone(user.Phone)
	}
	return FailWithData(c, 100, "", data)
}

// radiusLogin RADIUS 主认证
func radiusLogin(login dto.LoginAccount) (model.User, string, string) {
	u, err := service.RadiusService.Login(context.Background(), login.Username, login.Password)
	if err != nil {
		return model.User{}, "", "RADIUS 认证失败：" + err.Error()
	}
	return u.User, u.Note, ""
}

type mfaTicketRequest struct {
	Ticket string `json:"ticket"`
	mfaProofRequest
}

// LoginMfaSmsEndpoint 登录第二步：发送短信验证码
func (api AccountApi) LoginMfaSmsEndpoint(c echo.Context) error {
	var req mfaTicketRequest
	if err := c.Bind(&req); err != nil {
		return err
	}
	phone, err := service.MfaService.TicketSendSms(c.Request().Context(), req.Ticket, c.RealIP())
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	return Success(c, maps.Map{"phone": phone})
}

// LoginMfaWebauthnEndpoint 登录第二步：发起通行密钥验证
func (api AccountApi) LoginMfaWebauthnEndpoint(c echo.Context) error {
	var req mfaTicketRequest
	if err := c.Bind(&req); err != nil {
		return err
	}
	opts, err := service.MfaService.TicketBeginWebauthn(req.Ticket, c.RealIP(), requestOrigin(c))
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	return Success(c, opts)
}

// LoginMfaEndpoint 登录第二步：校验第二因素，通过后签发登录令牌。失败计入登录失败次数并写登录日志
func (api AccountApi) LoginMfaEndpoint(c echo.Context) error {
	var req mfaTicketRequest
	if err := c.Bind(&req); err != nil {
		return err
	}
	ip := c.RealIP()
	t, err := service.MfaService.Ticket(req.Ticket, ip)
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	if !service.LoginGuard.Begin(ip, t.LoginName) {
		service.MfaService.DropTicket(req.Ticket)
		return Fail(c, -1, "登录失败次数过多，请等待5分钟后再试")
	}
	t, user, err := service.MfaService.TicketVerify(c.Request().Context(), req.Ticket, ip, req.proof(), requestOrigin(c))
	if err != nil {
		count := service.LoginGuard.Failures(ip, t.LoginName)
		reason := "多因素认证失败（" + mfaMethodNames[req.Method] + "）：" + err.Error()
		_ = service.UserService.SaveLoginLog(ip, c.Request().UserAgent(), t.LoginName, false, t.Remember, "", reason)
		msg := err.Error()
		if errors.Is(err, service.ErrMfaTicket) {
			service.LoginGuard.Release(ip, t.LoginName)
		}
		return FailWithData(c, -1, msg, count)
	}
	service.LoginGuard.Reset(ip, t.LoginName)
	note := t.Note
	if v, ok := pendingLoginNotes.Get(user.ID); ok {
		pendingLoginNotes.Delete(user.ID)
		if note == "" {
			note, _ = v.(string)
		}
	}
	return api.loginResponse(c, dto.LoginAccount{Username: t.LoginName, Remember: t.Remember}, user, note)
}

// ── 通行密钥免密登录 ──

// PasskeyBeginEndpoint 生成免密登录的断言参数
func (api AccountApi) PasskeyBeginEndpoint(c echo.Context) error {
	opts, key, err := service.WebauthnService.BeginPasswordless(requestOrigin(c))
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	return Success(c, maps.Map{"key": key, "options": opts})
}

type passkeyFinishRequest struct {
	Key        string          `json:"key"`
	Remember   bool            `json:"remember"`
	Credential json.RawMessage `json:"credential"`
}

// PasskeyFinishEndpoint 校验免密登录的断言（要求用户验证，本身即多因素），签发登录令牌
func (api AccountApi) PasskeyFinishEndpoint(c echo.Context) error {
	var req passkeyFinishRequest
	if err := c.Bind(&req); err != nil {
		return err
	}
	ip, ua := c.RealIP(), c.Request().UserAgent()
	user, err := service.WebauthnService.FinishPasswordless(req.Key, req.Credential, requestOrigin(c))
	if err != nil {
		if !ssoLogLimited(ip, "passkey") {
			_ = service.UserService.SaveLoginLog(ip, ua, "", false, false, "", "通行密钥登录失败："+err.Error())
		}
		return Fail(c, -1, err.Error())
	}
	if user.Status == nt.StatusDisabled {
		_ = service.UserService.SaveLoginLog(ip, ua, user.Username, false, false, "", "该账户已停用")
		return Fail(c, -1, "该账户已停用")
	}
	return api.loginResponse(c, dto.LoginAccount{Username: user.Username, Remember: req.Remember}, user, "通行密钥登录")
}

// ── 个人中心 ──

// MfaStatusEndpoint 当前账号的多因素认证状态
func (api AccountApi) MfaStatusEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	passkeys, err := service.WebauthnService.List(account.ID)
	if err != nil {
		return err
	}
	phone := ""
	if account.Phone != "" {
		phone = service.MaskPhone(account.Phone)
	}
	return Success(c, maps.Map{
		"required":         service.MfaService.Required(account),
		"enforced":         service.MfaService.Enforced(account),
		"needsSetup":       service.MfaService.NeedsSetup(account),
		"methods":          service.MfaService.Methods(account),
		"idpManaged":       service.IdpManaged(account),
		"phone":            phone,
		"smsAvailable":     service.MfaService.SmsAvailable(),
		"radiusAvailable":  service.RadiusService.MfaEnabled(),
		"webauthnEnabled":  service.WebauthnService.RegistrationEnabled(),
		"passwordlessOpen": service.WebauthnService.PasswordlessAvailable(),
		"passkeys":         passkeys,
	})
}

// MfaSmsEndpoint 二次验证：向本人手机号发送验证码
func (api AccountApi) MfaSmsEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	phone, err := service.MfaService.StepUpSendSms(c.Request().Context(), account, c.RealIP())
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	return Success(c, maps.Map{"phone": phone})
}

// MfaWebauthnEndpoint 二次验证：发起通行密钥验证
func (api AccountApi) MfaWebauthnEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	opts, err := service.MfaService.StepUpBeginWebauthn(account, requestOrigin(c))
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	return Success(c, opts)
}

// stepUpCheck 已登录用户执行敏感操作前的第二因素校验；不需要多因素认证的账号直接通过。返回给用户的错误信息
func stepUpCheck(c echo.Context, account *model.User, proof *mfaProofRequest, legacyTOTP string) string {
	if !service.MfaService.Required(account) || len(service.MfaService.Methods(account)) == 0 {
		return ""
	}
	p := service.MfaProof{Method: service.MfaTOTP, Code: legacyTOTP}
	if proof != nil && proof.Method != "" {
		p = proof.proof()
	}
	if err := service.MfaService.StepUpVerify(c.Request().Context(), account, p, requestOrigin(c), c.RealIP()); err != nil {
		if errors.Is(err, service.ErrMfaCode) {
			return "双因素验证码不正确"
		}
		return err.Error()
	}
	return ""
}

// MfaEnforcePreviewEndpoint 按尚未保存的强制策略判断当前账号是否会被要求先登记验证方式（设置页保存前确认）
func (api AccountApi) MfaEnforcePreviewEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	split := func(v string) []string {
		var out []string
		for _, x := range strings.Split(v, ",") {
			if x = strings.TrimSpace(x); x != "" {
				out = append(out, x)
			}
		}
		return out
	}
	return Success(c, maps.Map{"needsSetup": service.MfaService.NeedsSetupUnder(account, c.QueryParam("mode"), split(c.QueryParam("roles")), split(c.QueryParam("groups")))})
}

// passwordRequest 修改验证方式的请求：登录密码，已有可用验证方式时还要第二因素（首次登记只要密码）
type passwordRequest struct {
	Password string           `json:"password"`
	Mfa      *mfaProofRequest `json:"mfa"`
}

// verifyOwner 修改验证方式前核对身份：登录密码 + 已有可用方式时的第二因素。返回给用户的错误信息
func verifyOwner(c echo.Context, account *model.User, password string, proof *mfaProofRequest) string {
	if len(password) > 100 || service.VerifyPassword(account, password) != nil {
		return "登录密码不正确"
	}
	if service.MfaService.Required(account) && len(service.MfaService.Methods(account)) > 0 && (proof == nil || proof.Method == "") {
		return "请先通过多因素认证"
	}
	return stepUpCheck(c, account, proof, "")
}

// WebauthnRegisterBeginEndpoint 登记通行密钥：先核对身份（防止拿到登录令牌的人登记自己的密钥）
func (api AccountApi) WebauthnRegisterBeginEndpoint(c echo.Context) error {
	if config.GlobalCfg.Demo {
		return Fail(c, 0, "演示模式禁止开启两步验证")
	}
	account, _ := GetCurrentAccount(c)
	var req passwordRequest
	if err := c.Bind(&req); err != nil {
		return err
	}
	if msg := verifyOwner(c, account, req.Password, req.Mfa); msg != "" {
		return Fail(c, -1, msg)
	}
	opts, key, err := service.WebauthnService.BeginRegistration(account, requestOrigin(c))
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	return Success(c, maps.Map{"key": key, "options": opts})
}

type webauthnRegisterRequest struct {
	Key        string          `json:"key"`
	Name       string          `json:"name"`
	Credential json.RawMessage `json:"credential"`
}

// WebauthnRegisterFinishEndpoint 保存浏览器创建的通行密钥
func (api AccountApi) WebauthnRegisterFinishEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	var req webauthnRegisterRequest
	if err := c.Bind(&req); err != nil {
		return err
	}
	row, err := service.WebauthnService.FinishRegistration(account, req.Key, req.Name, req.Credential, requestOrigin(c))
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	// 验证方式变更：之前签发的原生客户端连接令牌作废
	service.NativeTokenService.RevokeUser(account.ID)
	return Success(c, row)
}

// WebauthnDeleteEndpoint 删除通行密钥：需要再次核对身份
func (api AccountApi) WebauthnDeleteEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	var req passwordRequest
	if err := c.Bind(&req); err != nil {
		return err
	}
	if msg := verifyOwner(c, account, req.Password, req.Mfa); msg != "" {
		return Fail(c, -1, msg)
	}
	if err := service.WebauthnService.Delete(account.ID, c.Param("id")); err != nil {
		return Fail(c, -1, err.Error())
	}
	service.NativeTokenService.RevokeUser(account.ID)
	return Success(c, nil)
}

type phoneRequest struct {
	Phone    string           `json:"phone"`
	Password string           `json:"password"`
	Code     string           `json:"code"`
	Mfa      *mfaProofRequest `json:"mfa"`
}

// PhoneCodeEndpoint 修改手机号第一步：核对身份（密码，已有可用方式时加第二因素）后向新号码发送验证码
func (api AccountApi) PhoneCodeEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	var req phoneRequest
	if err := c.Bind(&req); err != nil {
		return err
	}
	phone, err := service.NormalizePhone(req.Phone)
	if err != nil || phone == "" {
		return Fail(c, -1, "手机号格式不正确")
	}
	if msg := verifyOwner(c, account, req.Password, req.Mfa); msg != "" {
		return Fail(c, -1, msg)
	}
	if err := service.MfaService.SendPhoneCode(c.Request().Context(), account, phone, c.RealIP()); err != nil {
		return Fail(c, -1, err.Error())
	}
	return Success(c, nil)
}

// PhoneEndpoint 修改手机号第二步：核对新号码收到的验证码（身份已在第一步核对）；清除手机号要核对身份
func (api AccountApi) PhoneEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	var req phoneRequest
	if err := c.Bind(&req); err != nil {
		return err
	}
	phone, err := service.NormalizePhone(req.Phone)
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	if phone == "" {
		if msg := verifyOwner(c, account, req.Password, req.Mfa); msg != "" {
			return Fail(c, -1, msg)
		}
		if err := service.SetUserPhone(account.ID, ""); err != nil {
			return err
		}
		service.NativeTokenService.RevokeUser(account.ID)
		return Success(c, nil)
	}
	if err := service.MfaService.ConfirmPhone(account, phone, req.Code); err != nil {
		return Fail(c, -1, err.Error())
	}
	service.NativeTokenService.RevokeUser(account.ID)
	return Success(c, nil)
}

func init() {
	// 短信、RADIUS 密钥不回显；服务地址或账号变了时必须重新填写密钥
	secretProperties = append(secretProperties, service.PropSmsAccessKey, service.PropRadiusSecret)
	secretTargets = append(secretTargets, struct {
		secret  string
		targets []string
		message string
	}{service.PropSmsAccessKey, []string{service.PropSmsProvider, service.PropSmsAccessKeyID, service.PropSmsEndpoint}, "短信服务商、AccessKey ID 或接口地址已变更，请重新填写 AccessKey Secret"}, struct {
		secret  string
		targets []string
		message string
	}{service.PropRadiusSecret, []string{service.PropRadiusServer}, "RADIUS 服务器地址已变更，请重新填写共享密钥"})
	propertyChecks = append(propertyChecks, radiusRolesCheck, needExternalURL(service.PropMfaWebauthnEnable, service.PropWebauthnPasswordless))
}

// radiusRolesCheck RADIUS 主认证与第二因素共用同一组服务器设置，同时开启时同一个目录密码会充当两个因素
func radiusRolesCheck(item map[string]interface{}, current map[string]string) string {
	if effectiveProperty(item, current, service.PropMfaRadiusEnable) == "true" && effectiveProperty(item, current, service.PropRadiusPrimary) == "true" {
		return "RADIUS 不能同时作为登录方式和第二因素：两者使用同一台服务器，同一个密码会被当作两个因素"
	}
	return ""
}

// needExternalURL 这些功能把外部访问地址当作身份标识（通行密钥的 RP ID、回调地址），开启前必须先设置；开启期间不能清空
func needExternalURL(switches ...string) func(item map[string]interface{}, current map[string]string) string {
	return func(item map[string]interface{}, current map[string]string) string {
		if effectiveProperty(item, current, service.PropExternalURL) != "" {
			return ""
		}
		for _, k := range switches {
			_, touched := item[k]
			_, urlTouched := item[service.PropExternalURL]
			if (touched || urlTouched) && effectiveProperty(item, current, k) == "true" {
				return "请先填写外部访问地址（系统设置 → 登录认证）"
			}
		}
		return ""
	}
}

// loginProviders 登录页的单点登录按钮（只含标识和按钮文字），由企业版登记
var loginProviders = func() any { return []struct{}{} }

// LoginOptionsEndpoint 登录页需要的公开信息：已开启的平台按钮、是否可以用通行密钥免密登录。不含任何配置
func (api AccountApi) LoginOptionsEndpoint(c echo.Context) error {
	return Success(c, map[string]any{
		"providers": loginProviders(),
		"passkey":   service.WebauthnService.PasswordlessAvailable(),
	})
}

// ssoLogLimiter 匿名请求触发的失败日志（state 不匹配、单点登录不可用）每个来源每分钟只记一条，避免被刷满登录日志
var ssoLogLimiter = gocache.New(time.Minute, 5*time.Minute)

func ssoLogLimited(ip, kind string) bool {
	return ssoLogLimiter.Add(ip+"|"+kind, struct{}{}, gocache.DefaultExpiration) != nil
}
