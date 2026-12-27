// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"context"
	"errors"
	"next-terminal/server/branding"
	"next-terminal/server/common"
	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"next-terminal/server/config"
	"next-terminal/server/dto"
	"next-terminal/server/global/cache"
	"next-terminal/server/license"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/labstack/echo/v4"
	gocache "github.com/patrickmn/go-cache"
	"gorm.io/gorm"
)

type AccountApi struct{}

// pendingLoginNotes 需要双因素的密码登录在第一步产生的登录日志说明（如外部账号跟随改名），按用户 ID 暂存在服务端，
// 第二步成功后写进成功登录日志。只在服务端内存里，不经过浏览器，客户端既读不到也伪造不了；
// 10 分钟内没有完成第二步就丢弃（改名本身在服务端日志里另有记录）
var pendingLoginNotes = gocache.New(10*time.Minute, 20*time.Minute)

func (api AccountApi) LoginEndpoint(c echo.Context) error {
	var loginAccount dto.LoginAccount
	if err := c.Bind(&loginAccount); err != nil {
		return err
	}

	ip := c.RealIP()
	if len(loginAccount.Password) > 100 {
		return Fail(c, -1, "您输入的密码过长")
	}
	if len(loginAccount.Username) > 200 || len(loginAccount.TOTP) > 20 {
		return Fail(c, -1, "您输入的账号或密码不正确")
	}

	// 检查锁定并预先计入一次失败，校验通过后撤销
	if !service.LoginGuard.Begin(ip, loginAccount.Username) {
		return Fail(c, -1, "登录失败次数过多，请等待5分钟后再试")
	}

	loginFailed := func(reason, msg string) error {
		count := service.LoginGuard.Failures(ip, loginAccount.Username)
		// 保存登录日志
		if err := service.UserService.SaveLoginLog(ip, c.Request().UserAgent(), loginAccount.Username, false, loginAccount.Remember, "", reason); err != nil {
			return err
		}
		return FailWithData(c, -1, msg, count)
	}

	user, note, reason := api.authenticate(loginAccount)
	if reason != "" {
		return loginFailed(reason, "您输入的账号或密码不正确")
	}

	// 密码校验通过后再提示停用，避免泄露账号是否存在
	if user.Status == nt.StatusDisabled {
		service.LoginGuard.Release(ip, loginAccount.Username)
		return Fail(c, -1, "该账户已停用")
	}

	// 账号密码正确，需要多因素认证（方式与策略见 service/mfa.go）
	if service.MfaService.Required(&user) {
		methods := service.MfaService.Methods(&user)
		switch {
		case len(methods) == 0:
			// 被强制策略覆盖但还没有任何验证方式：登录后只能进入个人中心登记（见中间件 Auth）
		case loginAccount.TOTP != "" && slices.Contains(methods, service.MfaTOTP):
			// 账号密码与身份验证器验证码一起提交（旧版客户端、脚本）
			if !common.ValidateOnce(user.ID, loginAccount.TOTP, user.TOTPSecret) {
				return loginFailed("双因素认证授权码不正确", "您输入双因素认证授权码不正确")
			}
		default:
			// 改名等说明在第一步产生，第二步不会再出现：暂存到服务端，第二步成功后写进登录日志
			if note != "" {
				pendingLoginNotes.Set(user.ID, note, gocache.DefaultExpiration)
			}
			service.LoginGuard.Release(ip, loginAccount.Username)
			return api.mfaChallenge(c, &user, loginAccount, note)
		}
	}
	service.LoginGuard.Reset(ip, loginAccount.Username)
	if v, ok := pendingLoginNotes.Get(user.ID); ok {
		pendingLoginNotes.Delete(user.ID)
		if note == "" {
			note, _ = v.(string)
		}
	}

	return api.loginResponse(c, loginAccount, user, note)
}

// authenticate 校验账号密码，返回账号、需要记入登录日志的说明（如外部账号跟随改名）和失败原因
// （失败原因只写登录日志，给用户的提示统一为“账号或密码不正确”）。
//   - 本地账号（含内置超级管理员）只比对本地密码，从不询问 LDAP；
//   - LDAP 账号向目录验证；
//   - 账号不存在且开启了 LDAP 登录时向目录验证，按规则映射或自动创建账号（不能接管同名的本地账号）；
//   - OIDC 账号不能用密码登录。
func (api AccountApi) authenticate(loginAccount dto.LoginAccount) (model.User, string, string) {
	user, err := repository.UserRepository.FindByUsername(context.Background(), loginAccount.Username)
	switch {
	case err == nil && !service.IsExternalUser(&user):
		if utils.Encoder.Match([]byte(user.Password), []byte(loginAccount.Password)) != nil {
			return model.User{}, "", "账号或密码不正确"
		}
		return user, "", ""
	case err == nil && user.Source == nt.SourceRadius:
		return radiusLogin(loginAccount)
	case err == nil && user.Source != nt.SourceLdap:
		return model.User{}, "", "单点登录账号不能使用密码登录"
	case err == nil, errors.Is(err, gorm.ErrRecordNotFound) && service.LdapService.Available():
		u, lerr := service.LdapService.Login(loginAccount.Username, loginAccount.Password)
		if lerr != nil {
			// 尚不存在的账号：目录验证失败时再试 RADIUS（开启了 RADIUS 主认证时）
			if err != nil && service.RadiusService.PrimaryEnabled() {
				if ru, note, reason := radiusLogin(loginAccount); reason == "" {
					return ru, note, ""
				} else {
					return model.User{}, "", "LDAP 认证失败：" + lerr.Error() + "；" + reason
				}
			}
			return model.User{}, "", "LDAP 认证失败：" + lerr.Error()
		}
		return u.User, u.Note, ""
	case errors.Is(err, gorm.ErrRecordNotFound) && service.RadiusService.PrimaryEnabled():
		return radiusLogin(loginAccount)
	default:
		return model.User{}, "", "账号或密码不正确"
	}
}

// startLoginReview 登录策略要求审批时创建登录审批并写出响应，此时返回 true，调用方不再签发令牌；由企业版登记。
// 没有登记时不需要审批
var startLoginReview = func(c echo.Context, _ dto.LoginAccount, user model.User, _ string) (pending bool, err error) {
	service.WarnLoginReviewSkipped(&user, c.RealIP())
	return false, nil
}

// loginResponse 登录成功：签发令牌、记录登录日志，返回账号信息和令牌（密码登录与单点登录共用）
func (api AccountApi) loginResponse(c echo.Context, loginAccount dto.LoginAccount, user model.User, note string) error {
	// 登录策略要求审批：先按其他策略检查能否登录，再创建登录审批，客户端轮询结果（见 startLoginReview）
	if pending, err := startLoginReview(c, loginAccount, user, note); err != nil || pending {
		return err
	}
	return api.completeLogin(c, loginAccount, user, note, "")
}

// completeLogin 签发令牌并返回登录结果（登录审批通过后也从这里完成登录，reviewTicketId 为通过的审批工单）
func (api AccountApi) completeLogin(c echo.Context, loginAccount dto.LoginAccount, user model.User, note, reviewTicketId string) error {
	token, err := api.issueLoginToken(loginAccount, user, c.RealIP(), reviewTicketId)
	if err != nil {
		return err
	}
	// 保存登录日志
	if err := service.UserService.SaveLoginLog(c.RealIP(), c.Request().UserAgent(), user.Username, true, loginAccount.Remember, service.TokenID(token), note); err != nil {
		return err
	}

	var menus []string
	if service.UserService.IsSuperAdmin(user.ID) {
		menus = service.MenuService.GetMenus()
	} else {
		roles, err := service.RoleService.GetRolesByUserId(user.ID)
		if err != nil {
			return err
		}
		for _, role := range roles {
			items := service.RoleService.GetMenuListByRole(role)
			menus = append(menus, items...)
		}
	}

	info := AccountInfo{
		Id:                 user.ID,
		Username:           user.Username,
		Nickname:           user.Nickname,
		Type:               user.Type,
		Source:             user.Source,
		EnableTotp:         user.TOTPSecret != "" && user.TOTPSecret != "-",
		Roles:              user.Roles,
		Menus:              menus,
		NeedChangePassword: service.PasswordPolicyService.MustChange(&user),
		PasswordPolicy:     service.PasswordPolicyService.Load(),
		Watermark:          service.PropertyService.Bool("enable-watermark"),
		NeedMfaSetup:       service.MfaService.NeedsSetup(&user),
		SourceURL:          sourceURL(),
		AuditDeleteLocked:  service.AuditDeleteLocked(),
	}

	return Success(c, maps.Map{
		"info":  info,
		"token": token,
	})
}

// issueLoginToken 签发登录令牌；经登录审批建立的会话记下审批工单（原生客户端连接时据此判断是否满足登录审批）
func (api AccountApi) issueLoginToken(loginAccount dto.LoginAccount, user model.User, ip, reviewTicketId string) (string, error) {
	// 判断当前时间是否允许该用户登录
	if err := service.LoginPolicyService.Check(user.ID, ip); err != nil {
		return "", err
	}

	token := service.NewToken()

	authorization := dto.Authorization{
		Token:          token,
		Type:           nt.LoginToken,
		Remember:       loginAccount.Remember,
		User:           &user,
		ReviewTicketId: reviewTicketId,
	}

	if authorization.Remember {
		// 记住登录有效期两周
		cache.TokenManager.Set(token, authorization, cache.RememberMeExpiration)
	} else {
		cache.TokenManager.Set(token, authorization, cache.NotRememberExpiration)
	}

	b := true
	// 修改登录状态
	err := repository.UserRepository.Update(context.Background(), &model.User{Online: &b, ID: user.ID})
	return token, err
}

func (api AccountApi) LogoutEndpoint(c echo.Context) error {
	token := GetToken(c)
	service.UserService.Logout(token)
	ClearTokenCookie(c)
	return Success(c, nil)
}

func (api AccountApi) ResetTOTPEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	// 解除双因素认证需要再次验证登录密码，防止令牌被盗后关闭 2FA
	var req struct {
		Password string `json:"password"`
	}
	if err := c.Bind(&req); err != nil {
		return err
	}
	if err := service.VerifyPassword(account, req.Password); err != nil {
		return Fail(c, -1, "您输入的密码不正确")
	}
	u := &model.User{
		TOTPSecret: "-",
		ID:         account.ID,
	}
	if err := repository.UserRepository.Update(Ctx(c), u); err != nil {
		return err
	}
	// 双因素认证已解除：之前签发的原生客户端连接令牌作废
	service.NativeTokenService.RevokeUser(account.ID)
	return Success(c, "")
}

func (api AccountApi) ChangePasswordEndpoint(c echo.Context) error {
	if config.GlobalCfg.Demo {
		return Fail(c, 0, "演示模式禁止修改密码")
	}
	account, _ := GetCurrentAccount(c)
	var changePassword dto.ChangePassword

	// 改密日志：被要求改密（首次登录、过期等）时记为 forced；被拒绝的请求同样记录
	action := model.PasswordLogSelf
	if service.PasswordPolicyService.MustChange(account) {
		action = model.PasswordLogForced
	}
	record := func(err error) {
		service.PasswordChangeLogService.Record(Ctx(c), service.PasswordChange{
			Category: model.PasswordLogCategoryUser, Action: action, TargetId: account.ID, TargetName: account.Username,
			Fields: []string{"password"}, Operator: account, ClientIP: c.RealIP(), Err: err,
			Secrets: []string{changePassword.OldPassword, changePassword.NewPassword},
		})
	}
	fail := func(msg string) error {
		record(errors.New(msg))
		return Fail(c, -1, msg)
	}

	if service.IsExternalUser(account) {
		return fail("外部账号的密码由 LDAP 或身份提供方管理，不能在这里修改")
	}
	if err := c.Bind(&changePassword); err != nil {
		return fail("请求格式不正确")
	}

	policy := service.PasswordPolicyService.Load()
	if err := policy.Validate(changePassword.NewPassword); err != nil {
		return fail(err.Error())
	}

	if err := utils.Encoder.Match([]byte(account.Password), []byte(changePassword.OldPassword)); err != nil {
		return fail("您输入的原密码不正确")
	}
	if err := service.PasswordPolicyService.CheckHistory(Ctx(c), account, changePassword.NewPassword, policy.History); err != nil {
		return fail(err.Error())
	}
	if err := service.PasswordPolicyService.SetPassword(Ctx(c), account, changePassword.NewPassword, false); err != nil {
		record(err)
		return err
	}
	record(nil)

	// 改密后让该用户的所有登录会话和 API 令牌失效
	service.UserService.RevokeAllCredentials(account.ID)
	if service.UserService.IsSuperAdmin(account.ID) {
		// 初始密码已不再有效，删掉安装时生成的密码文件
		_ = os.Remove(service.InitialAdminPasswordFile())
	}
	return Success(c, nil)
}

type AccountInfo struct {
	Id         string   `json:"id"`
	Username   string   `json:"username"`
	Nickname   string   `json:"nickname"`
	Type       string   `json:"type"`
	Source     string   `json:"source"` // 账号来源：local / ldap / oidc；外部账号不能修改本地密码
	EnableTotp bool     `json:"enableTotp"`
	Roles      []string `json:"roles"`
	Menus      []string `json:"menus"`
	// 必须先修改密码（被要求改密或已过期），此时只能访问个人中心的改密接口
	NeedChangePassword bool                   `json:"needChangePassword"`
	PasswordPolicy     service.PasswordPolicy `json:"passwordPolicy"`
	// 会话页面显示水印
	Watermark bool `json:"watermark"`
	// 管理员要求多因素认证但还没有可用的验证方式：只能进入个人中心登记
	NeedMfaSetup bool `json:"needMfaSetup"`
	// 已禁止手动删除审计记录：日志和会话页面不显示删除、清空
	AuditDeleteLocked bool `json:"auditDeleteLocked"`
	// 所运行版本的源码地址，只有社区版返回
	SourceURL string `json:"sourceUrl,omitempty"`
}

func sourceURL() string {
	if license.Current().Edition != license.EditionCommunity {
		return ""
	}
	return branding.ReleaseSourceURL()
}

func (api AccountApi) InfoEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	if strings.EqualFold("anonymous", account.Type) {
		return Success(c, account)
	}

	user, err := service.UserService.FindById(account.ID)
	if err != nil {
		return err
	}

	var menus []string
	if service.UserService.IsSuperAdmin(account.ID) {
		menus = service.MenuService.GetMenus()
	} else {
		roles, err := service.RoleService.GetRolesByUserId(account.ID)
		if err != nil {
			return err
		}
		for _, role := range roles {
			items := service.RoleService.GetMenuListByRole(role)
			menus = append(menus, items...)
		}
	}

	info := AccountInfo{
		Id:                 user.ID,
		Username:           user.Username,
		Nickname:           user.Nickname,
		Type:               user.Type,
		Source:             user.Source,
		EnableTotp:         user.TOTPSecret != "" && user.TOTPSecret != "-",
		Roles:              user.Roles,
		Menus:              menus,
		NeedChangePassword: service.PasswordPolicyService.MustChange(user),
		PasswordPolicy:     service.PasswordPolicyService.Load(),
		Watermark:          service.PropertyService.Bool("enable-watermark"),
		NeedMfaSetup:       service.MfaService.NeedsSetup(user),
		SourceURL:          sourceURL(),
		AuditDeleteLocked:  service.AuditDeleteLocked(),
	}
	return Success(c, info)
}

func (api AccountApi) MenuEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	if service.UserService.IsSuperAdmin(account.ID) {
		items := service.MenuService.GetMenus()
		return Success(c, items)
	}
	roles, err := service.RoleService.GetRolesByUserId(account.ID)
	if err != nil {
		return err
	}
	var menus []string
	for _, role := range roles {
		items := service.RoleService.GetMenuListByRole(role)
		menus = append(menus, items...)
	}
	return Success(c, menus)
}

func (api AccountApi) AccountStorageEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	storageId := account.ID
	storage, err := repository.StorageRepository.FindById(Ctx(c), storageId)
	if err != nil {
		return err
	}
	structMap := utils.StructToMap(storage)
	drivePath := service.StorageService.GetBaseDrivePath()
	dirSize, err := utils.DirSize(path.Join(drivePath, storageId))
	if err != nil {
		structMap["usedSize"] = -1
	} else {
		structMap["usedSize"] = dirSize
	}

	return Success(c, structMap)
}

func (api AccountApi) AccessTokenGetEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	accessToken, err := repository.AccessTokenRepository.FindByUserId(Ctx(c), account.ID)
	if err != nil {
		if errors.Is(gorm.ErrRecordNotFound, err) {
			accessToken = model.AccessToken{}
		} else {
			return err
		}
	}
	// 数据库只有令牌摘要，明文仅在生成时返回一次
	return Success(c, maps.Map{"exists": accessToken.ID != "", "created": accessToken.Created})
}

type accessTokenGenRequest struct {
	Password string `json:"password"`
	TOTP     string `json:"totp"`
	// 第二因素（totp / sms / radius / webauthn）；只填 totp 字段时按身份验证器处理
	Mfa *mfaProofRequest `json:"mfa"`
}

// AccessTokenGenEndpoint 生成 API 令牌需要验证登录密码（开启双因素时还要验证码）：
// 否则拿到登录令牌的人可以生成一个不会过期的 API 令牌
func (api AccountApi) AccessTokenGenEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	var req accessTokenGenRequest
	if err := c.Bind(&req); err != nil {
		return err
	}
	if len(req.Password) > 100 || service.VerifyPassword(account, req.Password) != nil {
		return Fail(c, -1, "登录密码不正确")
	}
	// 需要多因素认证的账号还要通过第二因素（与登录相同的方式），否则令牌被盗即可换得不过期的 API 令牌
	if msg := stepUpCheck(c, account, req.Mfa, req.TOTP); msg != "" {
		return Fail(c, -1, msg)
	}
	// 访问令牌不经过登录流程，需要登录审批的用户不能创建
	if service.LoginReviewRequired(account, c.RealIP()) {
		return Fail(c, -1, "登录策略要求审批，不能创建访问令牌")
	}
	token, err := service.AccessTokenService.GenAccessToken(account.ID)
	if err != nil {
		return err
	}
	return Success(c, maps.Map{"token": token})
}

func (api AccountApi) AccessTokenDelEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	if err := service.AccessTokenService.DelAccessToken(Ctx(c), account.ID); err != nil {
		return err
	}
	return Success(c, nil)
}
