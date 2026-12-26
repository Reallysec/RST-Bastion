// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"crypto/hmac"
	"crypto/md5"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"next-terminal/server/common/nt"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2869"
)

func modelUser(name string) model.User {
	return model.User{Username: name, Password: "Passw0rd!x", Nickname: name, Type: nt.TypeUser}
}

// createUser 建一个本地账号，测试结束后删除
func createUser(t *testing.T, name, phone string) model.User {
	t.Helper()
	id, err := UserService.CreateUser(tctx, modelUser(name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = UserService.DeleteUserById(id) })
	if phone != "" {
		if err := SetUserPhone(id, phone); err != nil {
			t.Fatal(err)
		}
	}
	u, err := repository.UserRepository.FindById(tctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// fakeSms 模拟阿里云短信接口，记录每个号码最近收到的验证码
type fakeSms struct {
	srv   *httptest.Server
	mu    sync.Mutex
	codes map[string]string
	sent  int
}

func newFakeSms(t *testing.T) *fakeSms {
	f := &fakeSms{codes: map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p map[string]string
		_ = json.Unmarshal([]byte(r.URL.Query().Get("TemplateParam")), &p)
		f.mu.Lock()
		f.codes[r.URL.Query().Get("PhoneNumbers")] = p["code"]
		f.sent++
		f.mu.Unlock()
		_, _ = w.Write([]byte(`{"Code":"OK","Message":"OK"}`))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSms) code(phone string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.codes[phone]
}

// useMfa 开启短信（指向模拟服务）
func useMfa(t *testing.T, sms *fakeSms, props map[string]interface{}) {
	t.Helper()
	all := map[string]interface{}{
		PropMfaSmsEnable: "true", PropSmsProvider: SmsAliyun, PropSmsAccessKeyID: "ak", PropSmsAccessKey: "sk",
		PropSmsSignName: "test", PropSmsTemplate: "SMS_1", PropSmsEndpoint: sms.srv.URL,
	}
	for k, v := range props {
		all[k] = v
	}
	setProps(t, all)
}

func digitsPhone() string {
	b := []byte(NewToken())
	out := []byte("139")
	for _, c := range b {
		if len(out) == 11 {
			break
		}
		out = append(out, '0'+c%10)
	}
	return string(out)
}

func TestMfaPolicy(t *testing.T) {
	sms := newFakeSms(t)
	useMfa(t, sms, map[string]interface{}{PropMfaEnforce: "off"})
	u := createUser(t, uniqueName("pol"), "")
	if MfaService.Required(&u) || MfaService.NeedsSetup(&u) {
		t.Fatal("no policy, no enrollment: MFA must not be required")
	}
	setProps(t, map[string]interface{}{PropMfaEnforce: "all"})
	if !MfaService.Required(&u) || !MfaService.NeedsSetup(&u) {
		t.Fatal("enforced without methods must need setup")
	}
	_ = SetUserPhone(u.ID, digitsPhone())
	u, _ = repository.UserRepository.FindById(tctx, u.ID)
	if m := MfaService.Methods(&u); len(m) != 1 || m[0] != MfaSMS || MfaService.NeedsSetup(&u) {
		t.Fatalf("methods with phone: %v", m)
	}
	// 按用户组强制
	setProps(t, map[string]interface{}{PropMfaEnforce: "selected", PropMfaEnforceGroups: "g-mfa", PropMfaEnforceRoles: ""})
	if MfaService.Enforced(&u) {
		t.Fatal("user outside the group enforced")
	}
	_ = repository.UserGroupMemberRepository.Create(tctx, &model.UserGroupMember{ID: utils.UUID(), UserId: u.ID, UserGroupId: "g-mfa"})
	// 判断结果短时缓存：调整用户组后最多延迟 enforcedTTL 生效
	if MfaService.Enforced(&u) {
		t.Fatal("enforced result not cached")
	}
	MfaService.enforcedCache.Flush()
	if !MfaService.Enforced(&u) {
		t.Fatal("group member not enforced")
	}
	// 关闭强制策略：用户自己开启的身份验证器仍然要求
	setProps(t, map[string]interface{}{PropMfaEnforce: "off"})
	if MfaService.Enforced(&u) {
		t.Fatal("enforced with the policy off")
	}
	u.TOTPSecret = "JBSWY3DPEHPK3PXP"
	if !MfaService.Required(&u) {
		t.Fatal("personal TOTP must stay required")
	}
	// 单点登录账号由身份提供方负责
	u.Source = nt.SourceFeishu
	if MfaService.Required(&u) {
		t.Fatal("IdP-managed account must skip local MFA")
	}
}

func TestMfaTicketSmsFlow(t *testing.T) {
	sms := newFakeSms(t)
	useMfa(t, sms, map[string]interface{}{PropMfaEnforce: "all"})
	phone := digitsPhone()
	u := createUser(t, uniqueName("sms"), phone)
	ip := "10.1.0." + NewToken()[:2]

	ticket, err := MfaService.NewTicket(&u, u.Username, false, "", ip)
	if err != nil {
		t.Fatal(err)
	}
	masked, err := MfaService.TicketSendSms(tctx, ticket, ip)
	if err != nil || masked != MaskPhone(phone) {
		t.Fatalf("send: %v %s", err, masked)
	}
	code := sms.code(phone)
	if len(code) != 6 {
		t.Fatalf("code %q", code)
	}
	// 60 秒内不能再发
	if _, err := MfaService.TicketSendSms(tctx, ticket, ip); !errors.Is(err, ErrSmsTooOften) {
		t.Fatalf("rate limit: %v", err)
	}
	// 其他来源 IP 拿不到这张凭据
	if _, _, err := MfaService.TicketVerify(tctx, ticket, "10.9.9.9", MfaProof{Method: MfaSMS, Code: code}, ""); !errors.Is(err, ErrMfaTicket) {
		t.Fatalf("ip binding: %v", err)
	}
	// 不提供的方式被拒绝
	if _, _, err := MfaService.TicketVerify(tctx, ticket, ip, MfaProof{Method: MfaTOTP, Code: "000000"}, ""); !errors.Is(err, ErrMfaMethod) {
		t.Fatalf("method: %v", err)
	}
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	if _, _, err := MfaService.TicketVerify(tctx, ticket, ip, MfaProof{Method: MfaSMS, Code: wrong}, ""); !errors.Is(err, ErrMfaCode) {
		t.Fatalf("wrong code: %v", err)
	}
	tk, user, err := MfaService.TicketVerify(tctx, ticket, ip, MfaProof{Method: MfaSMS, Code: code}, "")
	if err != nil || user.ID != u.ID || tk.LoginName != u.Username {
		t.Fatalf("verify: %v", err)
	}
	// 凭据只能用一次
	if _, _, err := MfaService.TicketVerify(tctx, ticket, ip, MfaProof{Method: MfaSMS, Code: code}, ""); !errors.Is(err, ErrMfaTicket) {
		t.Fatalf("ticket reuse: %v", err)
	}
}

func TestMfaAttemptLimit(t *testing.T) {
	sms := newFakeSms(t)
	useMfa(t, sms, map[string]interface{}{PropMfaEnforce: "all"})
	phone := digitsPhone()
	u := createUser(t, uniqueName("brute"), phone)
	ip := "10.2.0.1"
	ticket, _ := MfaService.NewTicket(&u, u.Username, false, "", ip)
	if _, err := MfaService.TicketSendSms(tctx, ticket, ip); err != nil {
		t.Fatal(err)
	}
	code := sms.code(phone)
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	for i := 0; i < mfaMaxAttempts; i++ {
		if _, _, err := MfaService.TicketVerify(tctx, ticket, ip, MfaProof{Method: MfaSMS, Code: wrong}, ""); !errors.Is(err, ErrMfaCode) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	// 尝试次数用尽后凭据作废，正确的验证码也不再接受
	if _, _, err := MfaService.TicketVerify(tctx, ticket, ip, MfaProof{Method: MfaSMS, Code: code}, ""); !errors.Is(err, ErrMfaTicket) {
		t.Fatalf("after limit: %v", err)
	}
}

func TestSmsCodeExpires(t *testing.T) {
	sms := newFakeSms(t)
	useMfa(t, sms, map[string]interface{}{PropMfaEnforce: "all", PropSmsCodeTTL: "1"})
	phone := digitsPhone()
	u := createUser(t, uniqueName("exp"), phone)
	ch := &MfaChallenge{UserID: u.ID}
	sent, err := MfaService.sendSms(tctx, &u, phone, "10.3.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ch.setSms(sent)
	ch.SmsExpires = time.Now().Add(-time.Second)
	if err := MfaService.checkSms(ch, &u, phone, sms.code(phone)); err == nil {
		t.Fatal("expired code accepted")
	}
}

func TestPhoneChangeNeedsCodeFromNewNumber(t *testing.T) {
	sms := newFakeSms(t)
	useMfa(t, sms, nil)
	u := createUser(t, uniqueName("ph"), "")
	phone := digitsPhone()
	if err := MfaService.SendPhoneCode(tctx, &u, phone, "10.4.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := MfaService.ConfirmPhone(&u, digitsPhone(), sms.code(phone)); err == nil {
		t.Fatal("code accepted for a different number")
	}
	if err := MfaService.ConfirmPhone(&u, phone, sms.code(phone)); err != nil {
		t.Fatal(err)
	}
	got, _ := repository.UserRepository.FindById(tctx, u.ID)
	if got.Phone != phone {
		t.Fatalf("phone %q", got.Phone)
	}
}

// ── RADIUS ──

// fakeRadius 本地 RADIUS 服务器：校验请求的 Message-Authenticator，PAP / CHAP 按 users 验证
type fakeRadius struct {
	addr      string
	users     map[string]string
	noMA      bool // 响应不带 Message-Authenticator
	gotMA     bool
	chapCalls int
}

func newFakeRadius(t *testing.T, secret string) *fakeRadius {
	f := &fakeRadius{users: map[string]string{}}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.addr = pc.LocalAddr().String()
	srv := &radius.PacketServer{
		SecretSource: radius.StaticSecretSource([]byte(secret)),
		Handler: radius.HandlerFunc(func(w radius.ResponseWriter, r *radius.Request) {
			// 请求的 Message-Authenticator
			if ma, err := rfc2869.MessageAuthenticator_Lookup(r.Packet); err == nil {
				cp := *r.Packet
				cp.Attributes = nil
				for _, avp := range r.Packet.Attributes {
					v := avp.Attribute
					if avp.Type == rfc2869.MessageAuthenticator_Type {
						v = make([]byte, 16)
					}
					cp.Attributes = append(cp.Attributes, &radius.AVP{Type: avp.Type, Attribute: v})
				}
				raw, _ := cp.MarshalBinary()
				f.gotMA = hmac.Equal(ma, messageAuthenticator(raw, []byte(secret)))
			}
			name := rfc2865.UserName_GetString(r.Packet)
			want, ok := f.users[name]
			accept := false
			if chap := rfc2865.CHAPPassword_Get(r.Packet); chap != nil {
				f.chapCalls++
				h := md5.New()
				h.Write(chap[:1])
				h.Write([]byte(want))
				h.Write(rfc2865.CHAPChallenge_Get(r.Packet))
				accept = ok && hmac.Equal(h.Sum(nil), chap[1:])
			} else {
				accept = ok && rfc2865.UserPassword_GetString(r.Packet) == want
			}
			code := radius.CodeAccessReject
			if accept {
				code = radius.CodeAccessAccept
			}
			resp := r.Response(code)
			if !f.noMA {
				_ = rfc2869.MessageAuthenticator_Set(resp, make([]byte, 16))
				raw, _ := resp.MarshalBinary()
				_ = rfc2869.MessageAuthenticator_Set(resp, messageAuthenticator(raw, []byte(secret)))
			}
			_ = w.Write(resp)
		}),
	}
	go func() { _ = srv.Serve(pc) }()
	t.Cleanup(func() { _ = srv.Shutdown(tctx) })
	return f
}

func TestRadiusPapChapAndMessageAuthenticator(t *testing.T) {
	f := newFakeRadius(t, "radsecret")
	f.users["alice"] = "246810"
	cfg := RadiusConfig{Server: f.addr, Secret: "radsecret", Timeout: 2 * time.Second, NasID: "test", RequireMA: true}
	ctx := tctx
	if err := RadiusService.Authenticate(ctx, cfg, "alice", "246810"); err != nil {
		t.Fatalf("pap: %v", err)
	}
	if !f.gotMA {
		t.Fatal("request Message-Authenticator missing or wrong")
	}
	if err := RadiusService.Authenticate(ctx, cfg, "alice", "000000"); !errors.Is(err, ErrRadiusReject) {
		t.Fatalf("pap wrong: %v", err)
	}
	cfg.CHAP = true
	if err := RadiusService.Authenticate(ctx, cfg, "alice", "246810"); err != nil || f.chapCalls == 0 {
		t.Fatalf("chap: %v", err)
	}
	if err := RadiusService.Authenticate(ctx, cfg, "alice", "1"); !errors.Is(err, ErrRadiusReject) {
		t.Fatalf("chap wrong: %v", err)
	}
	// 响应缺少 Message-Authenticator：默认拒绝（BlastRADIUS），关闭检查后接受
	f.noMA = true
	if err := RadiusService.Authenticate(ctx, cfg, "alice", "246810"); err == nil {
		t.Fatal("response without Message-Authenticator accepted")
	}
	cfg.RequireMA = false
	if err := RadiusService.Authenticate(ctx, cfg, "alice", "246810"); err != nil {
		t.Fatal(err)
	}
	// 共享密钥不对：响应认证码校验失败，超时
	cfg.Secret, cfg.Timeout = "wrong", 1500*time.Millisecond
	if err := RadiusService.Authenticate(ctx, cfg, "alice", "246810"); err == nil {
		t.Fatal("wrong secret accepted")
	}
}

func TestRadiusAsSecondFactorAndPrimary(t *testing.T) {
	f := newFakeRadius(t, "radsecret")
	sms := newFakeSms(t)
	useMfa(t, sms, map[string]interface{}{
		PropMfaEnforce: "all", PropMfaSmsEnable: "false", PropMfaRadiusEnable: "true", PropRadiusServer: f.addr, PropRadiusSecret: "radsecret",
		PropRadiusPrimary: "false", PropRadiusJIT: "true",
	})
	u := createUser(t, uniqueName("rad"), "")
	f.users[u.Username] = "135790"
	if m := MfaService.Methods(&u); len(m) != 1 || m[0] != MfaRadius {
		t.Fatalf("methods %v", m)
	}
	ticket, _ := MfaService.NewTicket(&u, u.Username, false, "", "10.5.0.1")
	if _, _, err := MfaService.TicketVerify(tctx, ticket, "10.5.0.1", MfaProof{Method: MfaRadius, Code: "111111"}, ""); !errors.Is(err, ErrMfaCode) {
		t.Fatalf("wrong otp: %v", err)
	}
	if _, _, err := MfaService.TicketVerify(tctx, ticket, "10.5.0.1", MfaProof{Method: MfaRadius, Code: "135790"}, ""); err != nil {
		t.Fatal(err)
	}

	// 主认证：首次登录自动创建 RADIUS 账号；不能接管同名的本地账号。
	// 与第二因素共用同一台服务器时第二因素不再提供（同一个目录密码不能充当两个因素）
	setProps(t, map[string]interface{}{PropRadiusPrimary: "true"})
	if RadiusService.MfaEnabled() || len(MfaService.Methods(&u)) != 0 {
		t.Fatal("radius second factor offered while radius is the primary source")
	}
	name := uniqueName("radp")
	cleanupUser(t, name)
	f.users[name] = "rad-pass"
	l, err := RadiusService.Login(tctx, name, "rad-pass")
	if err != nil || l.Source != nt.SourceRadius {
		t.Fatalf("primary: %v %+v", err, l.User)
	}
	if err := VerifyPassword(&l.User, "rad-pass"); err != nil {
		t.Fatalf("verify password: %v", err)
	}
	f.users[u.Username] = "local-collision"
	if _, err := RadiusService.Login(tctx, u.Username, "local-collision"); !errors.Is(err, ErrExternalConflict) {
		t.Fatalf("takeover: %v", err)
	}
}

func TestWebauthnNeedsDomain(t *testing.T) {
	setProps(t, map[string]interface{}{PropExternalURL: ""})
	if _, _, err := WebauthnService.RelyingParty("http://127.0.0.1:8088"); err == nil {
		t.Fatal("IP address accepted as RP ID")
	}
	w, origin, err := WebauthnService.RelyingParty("http://localhost:8088")
	if err != nil || w.Config.RPID != "localhost" || origin != "http://localhost:8088" {
		t.Fatalf("rp %v %s", err, origin)
	}
	// 外部访问地址优先：请求地址不同也以外部地址为准
	setProps(t, map[string]interface{}{PropExternalURL: "https://bastion.example.com"})
	w, origin, err = WebauthnService.RelyingParty("http://localhost:8088")
	if err != nil || w.Config.RPID != "bastion.example.com" || origin != "https://bastion.example.com" {
		t.Fatalf("rp %v %s", err, origin)
	}
}

// RADIUS 账号的登录密码由 RADIUS 验证：不能再用 RADIUS 作第二因素（同一密码输两遍即可通过）
func TestRadiusUserNeverGetsRadiusSecondFactor(t *testing.T) {
	f := newFakeRadius(t, "radsecret")
	sms := newFakeSms(t)
	useMfa(t, sms, map[string]interface{}{
		PropMfaEnforce: "all", PropMfaSmsEnable: "false", PropMfaRadiusEnable: "true", PropRadiusServer: f.addr, PropRadiusSecret: "radsecret",
		PropRadiusPrimary: "false",
	})
	u := createUser(t, uniqueName("rsrc"), "")
	u.Source = nt.SourceRadius
	f.users[u.Username] = "same-password"
	if m := MfaService.Methods(&u); len(m) != 0 || !MfaService.NeedsSetup(&u) {
		t.Fatalf("radius user offered %v", m)
	}
	if err := RadiusService.VerifyCode(tctx, &u, "same-password"); err == nil {
		t.Fatal("radius second factor accepted for a radius user")
	}
	if err := MfaService.StepUpVerify(tctx, &u, MfaProof{Method: MfaRadius, Code: "same-password"}, "", "10.5.1.1"); !errors.Is(err, ErrMfaMethod) {
		t.Fatalf("step-up: %v", err)
	}
}

// 单点登录账号在网页上豁免本地多因素认证，但内置 SSH（公钥登录不经过身份提供方）仍然要求
func TestIdpUserTerminalStillNeedsMfa(t *testing.T) {
	sms := newFakeSms(t)
	useMfa(t, sms, map[string]interface{}{PropMfaEnforce: "off"})
	u := createUser(t, uniqueName("idpssh"), "")
	u.Source = nt.SourceOidc
	if MfaService.Required(&u) || MfaService.TerminalRequired(&u) {
		t.Fatal("no policy and no method: nothing required")
	}
	u.TOTPSecret = "JBSWY3DPEHPK3PXP"
	if MfaService.Required(&u) {
		t.Fatal("web login of an IdP user must stay exempt")
	}
	if !MfaService.TerminalRequired(&u) || !slices.Contains(MfaService.TerminalMethods(&u), MfaTOTP) {
		t.Fatal("terminal login must require the user's TOTP")
	}
	u.TOTPSecret = ""
	setProps(t, map[string]interface{}{PropMfaEnforce: "all"})
	if !MfaService.TerminalRequired(&u) || len(MfaService.TerminalMethods(&u)) != 0 {
		t.Fatal("enforced IdP user without methods must be refused at the terminal")
	}
	_ = SetUserPhone(u.ID, digitsPhone())
	u.Phone = digitsPhone()
	if !slices.Contains(MfaService.TerminalMethods(&u), MfaSMS) {
		t.Fatal("enforced IdP user with a phone must get SMS at the terminal")
	}
}

// 二次验证：用尽次数后状态保留到过期（不能删掉重来），失败同时计入登录失败计数
func TestStepUpAttemptsAreNotReset(t *testing.T) {
	sms := newFakeSms(t)
	useMfa(t, sms, map[string]interface{}{PropMfaEnforce: "off", "login-lock-count": "100"})
	u := createUser(t, uniqueName("stepup"), "")
	u.TOTPSecret = "JBSWY3DPEHPK3PXP"
	ip := "10.6.0." + NewToken()[:2]
	t.Cleanup(func() { MfaService.stepUps.Delete(u.ID); LoginGuard.Reset(ip, u.Username) })
	for i := 0; i < mfaMaxAttempts; i++ {
		if err := MfaService.StepUpVerify(tctx, &u, MfaProof{Method: MfaTOTP, Code: "000000"}, "", ip); !errors.Is(err, ErrMfaCode) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	for i := 0; i < 3; i++ {
		if err := MfaService.StepUpVerify(tctx, &u, MfaProof{Method: MfaTOTP, Code: "000000"}, "", ip); !errors.Is(err, ErrMfaTooMany) {
			t.Fatalf("after limit %d: %v", i, err)
		}
	}
	if n := LoginGuard.Failures(ip, u.Username); n != mfaMaxAttempts+3 {
		t.Fatalf("login guard failures %d", n)
	}
	// 达到登录锁定阈值后直接拒绝
	MfaService.stepUps.Delete(u.ID)
	setProps(t, map[string]interface{}{"login-lock-count": "3"})
	if err := MfaService.StepUpVerify(tctx, &u, MfaProof{Method: MfaTOTP, Code: "000000"}, "", ip); !errors.Is(err, ErrMfaLocked) {
		t.Fatalf("locked: %v", err)
	}
}

// 慢的 RADIUS 不能拖住其他用户的登录：校验期间不持有全局锁
func TestSlowRadiusDoesNotBlockOtherTickets(t *testing.T) {
	block := make(chan struct{})
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { close(block); _ = conn.Close() })
	go func() { // 收到请求后不回复，直到测试结束
		buf := make([]byte, 4096)
		for {
			if _, _, err := conn.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	sms := newFakeSms(t)
	useMfa(t, sms, map[string]interface{}{
		PropMfaEnforce: "all", PropMfaRadiusEnable: "true", PropRadiusServer: conn.LocalAddr().String(), PropRadiusSecret: "radsecret",
		PropRadiusPrimary: "false", PropRadiusTimeout: "5",
	})
	slow := createUser(t, uniqueName("slow"), "")
	fast := createUser(t, uniqueName("fast"), "")
	fast.TOTPSecret = "JBSWY3DPEHPK3PXP"
	_ = repository.UserRepository.Update(tctx, &model.User{ID: fast.ID, TOTPSecret: fast.TOTPSecret})
	st, _ := MfaService.NewTicket(&slow, slow.Username, false, "", "10.7.0.1")
	ft, _ := MfaService.NewTicket(&fast, fast.Username, false, "", "10.7.0.2")
	go func() {
		_, _, _ = MfaService.TicketVerify(tctx, st, "10.7.0.1", MfaProof{Method: MfaRadius, Code: "123456"}, "")
	}()
	time.Sleep(200 * time.Millisecond)
	done := make(chan error, 1)
	go func() {
		_, _, err := MfaService.TicketVerify(tctx, ft, "10.7.0.2", MfaProof{Method: MfaTOTP, Code: "000000"}, "")
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrMfaCode) {
			t.Fatalf("fast ticket: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("another ticket blocked behind a slow RADIUS server")
	}
	// 慢请求进行中，同一凭据的并发尝试仍受次数限制（次数在锁内预留）
	if tk, err := MfaService.Ticket(st, "10.7.0.1"); err != nil || tk.Attempts != 1 {
		t.Fatalf("reserved attempts %d %v", tk.Attempts, err)
	}
}

// 阿里云签名的规范化路径必须是实际请求的路径：自定义接口地址带路径时签名也要对得上
func TestAliyunSignsCustomEndpointPath(t *testing.T) {
	var gotPath, gotAuth, want string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.EscapedPath(), r.Header.Get("Authorization")
		headers := map[string]string{"host": r.Host}
		for _, k := range []string{"x-acs-action", "x-acs-version", "x-acs-date", "x-acs-signature-nonce", "x-acs-content-sha256"} {
			headers[k] = r.Header.Get(k)
		}
		want = aliyunSign(http.MethodPost, r.URL.EscapedPath(), r.URL.Query(), headers, sha256Hex(nil), "ak", "sk")
		_, _ = w.Write([]byte(`{"Code":"OK","Message":"OK"}`))
	}))
	t.Cleanup(srv.Close)
	cfg := SmsConfig{Provider: SmsAliyun, AccessKeyID: "ak", AccessKey: "sk", SignName: "s", Template: "SMS_1", TemplateVar: "code", Endpoint: srv.URL + "/proxy/aliyun"}
	if err := smsService.Send(tctx, cfg, "13900000000", "123456"); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/proxy/aliyun/" || gotAuth != want {
		t.Fatalf("path %s\nauth %s\nwant %s", gotPath, gotAuth, want)
	}
}

// 保存强制策略前的确认：按尚未保存的策略判断是否会被要求先登记验证方式
func TestNeedsSetupUnderUnsavedPolicy(t *testing.T) {
	sms := newFakeSms(t)
	useMfa(t, sms, map[string]interface{}{PropMfaEnforce: "off"})
	u := createUser(t, uniqueName("prev"), "")
	if !MfaService.NeedsSetupUnder(&u, "all", nil, nil) || MfaService.NeedsSetupUnder(&u, "off", nil, nil) {
		t.Fatal("preview for all / off")
	}
	if MfaService.NeedsSetupUnder(&u, "selected", nil, []string{"g-other"}) {
		t.Fatal("user outside the selected groups")
	}
	u.Phone = digitsPhone() // 强制后短信可用：不需要先登记
	if MfaService.NeedsSetupUnder(&u, "all", nil, nil) {
		t.Fatal("user with a phone needs no setup")
	}
}
