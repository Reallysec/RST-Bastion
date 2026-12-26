// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"time"

	"next-terminal/server/common/nt"
	"next-terminal/server/dto"
	"next-terminal/server/global/cache"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
)

// publicKeyRecentLogin 没有登录密码的单点登录账号添加公钥时，要求在这段时间内登录过
const publicKeyRecentLogin = 10 * time.Minute

// loginTokenAccount 公钥接口只接受登录令牌：API 令牌长期有效，不能用来给账号加一个永久的登录凭据
func loginTokenAccount(c echo.Context) (*model.User, bool) {
	v, ok := cache.TokenManager.Get(GetToken(c))
	if !ok {
		return nil, false
	}
	auth := v.(dto.Authorization)
	if auth.Type != nt.LoginToken || auth.User == nil {
		return nil, false
	}
	return auth.User, true
}

// verifyPublicKeyReauth 添加公钥前再次验证身份：拿到登录令牌的人不能悄悄加一把公钥，
// 公钥不随改密失效，否则会成为持久的后门。
// 有登录密码的账号（本地、LDAP、RADIUS）验证密码，需要多因素认证时还要第二因素（与生成 API 令牌相同的 stepUpCheck）；
// OIDC、企业微信、钉钉、飞书账号没有本地密码，要求当前登录在 10 分钟内完成。
func verifyPublicKeyReauth(c echo.Context, account *model.User, password, totp string, mfa *mfaProofRequest) string {
	if service.IdpManaged(account) {
		log, err := repository.LoginLogRepository.FindById(Ctx(c), GetToken(c))
		if err != nil || time.Since(log.LoginTime.Time) > publicKeyRecentLogin {
			return "单点登录账号添加公钥需要最近 10 分钟内登录过，请退出后重新登录再添加"
		}
		return ""
	}
	if len(password) > 100 || service.VerifyPassword(account, password) != nil {
		return "登录密码不正确"
	}
	return stepUpCheck(c, account, mfa, totp)
}

const errPublicKeyLoginToken = "SSH 公钥只能在登录后管理，不能使用 API 令牌"

// PublicKeyListEndpoint 当前用户登记的 SSH 公钥
func (api AccountApi) PublicKeyListEndpoint(c echo.Context) error {
	account, ok := loginTokenAccount(c)
	if !ok {
		return Fail(c, -1, errPublicKeyLoginToken)
	}
	items, err := repository.UserPublicKeyRepository.FindByUserId(Ctx(c), account.ID)
	if err != nil {
		return err
	}
	return Success(c, items)
}

// PublicKeyAddEndpoint 登记一把 SSH 公钥，需要再次验证身份
func (api AccountApi) PublicKeyAddEndpoint(c echo.Context) error {
	var in struct {
		Name      string           `json:"name"`
		PublicKey string           `json:"publicKey"`
		Password  string           `json:"password"`
		TOTP      string           `json:"totp"` // 旧版前端只传 TOTP
		Mfa       *mfaProofRequest `json:"mfa"`
	}
	if err := c.Bind(&in); err != nil {
		return err
	}
	account, ok := loginTokenAccount(c)
	if !ok {
		return Fail(c, -1, errPublicKeyLoginToken)
	}
	if msg := verifyPublicKeyReauth(c, account, in.Password, in.TOTP, in.Mfa); msg != "" {
		return Fail(c, -1, msg)
	}
	item, err := service.UserPublicKeyService.Add(Ctx(c), account.ID, in.Name, in.PublicKey)
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	return Success(c, item)
}

// PublicKeyDelEndpoint 删除自己的 SSH 公钥
func (api AccountApi) PublicKeyDelEndpoint(c echo.Context) error {
	account, ok := loginTokenAccount(c)
	if !ok {
		return Fail(c, -1, errPublicKeyLoginToken)
	}
	if err := service.UserPublicKeyService.Delete(Ctx(c), account.ID, c.Param("id")); err != nil {
		return Fail(c, -1, err.Error())
	}
	return Success(c, nil)
}

// PublicKeyListEndpoint 管理员查看用户登记的 SSH 公钥
func (api UserApi) PublicKeyListEndpoint(c echo.Context) error {
	// 多组织：只能查看当前组织成员的公钥（系统级用户不限）
	if !userVisible(c, c.Param("id")) {
		return Fail(c, 404, "用户不存在")
	}
	items, err := repository.UserPublicKeyRepository.FindByUserId(Ctx(c), c.Param("id"))
	if err != nil {
		return err
	}
	return Success(c, items)
}

// PublicKeyDelEndpoint 管理员删除用户登记的 SSH 公钥（如员工设备丢失、账号疑似被盗用）
func (api UserApi) PublicKeyDelEndpoint(c echo.Context) error {
	// 删除公钥会影响用户登录：与修改用户相同，只能操作自己有权管理的用户
	if !userVisible(c, c.Param("id")) {
		return Fail(c, 404, "用户不存在")
	}
	if targetDenied(c, []string{c.Param("id")}) {
		return Fail(c, -1, "不能操作超级管理员或权限超出你角色范围的用户")
	}
	if err := service.UserPublicKeyService.Delete(Ctx(c), c.Param("id"), c.Param("keyId")); err != nil {
		return Fail(c, -1, err.Error())
	}
	return Success(c, nil)
}
