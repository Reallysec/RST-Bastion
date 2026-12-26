// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"next-terminal/server/branding"
	"next-terminal/server/common"
	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"next-terminal/server/config"
	"next-terminal/server/dto"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
)

// ReloadTOTPEndpoint 生成新的验证器密钥，不保存：用户在 ConfirmTOTPEndpoint 证明已绑定后才生效
func (api AccountApi) ReloadTOTPEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	key, err := common.NewTOTP(branding.Name, account.Username)
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	qr, err := common.TOTPQRCode(key)
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	return Success(c, maps.Map{
		"qr":     qr,
		"secret": key.Secret(),
	})
}

// ConfirmTOTPEndpoint 绑定验证器
func (api AccountApi) ConfirmTOTPEndpoint(c echo.Context) error {
	if config.GlobalCfg.Demo {
		return Fail(c, 0, "演示模式禁止开启两步验证")
	}
	account, _ := GetCurrentAccount(c)
	var req dto.ConfirmTOTP
	if err := c.Bind(&req); err != nil {
		return err
	}
	if account.Source == nt.SourceOidc {
		return Fail(c, -1, "单点登录账号的多因素认证由身份提供方负责")
	}
	// 首次开启也要验证密码，否则拿到登录令牌的人可以绑定自己的验证器，把账号主人锁在外面
	if err := service.VerifyPassword(account, req.Password); err != nil {
		return Fail(c, -1, "开启或重新绑定双因素认证需要输入正确的登录密码")
	}
	if !common.Validate(req.TOTP, req.Secret) {
		return Fail(c, -1, "TOTP 验证失败，请重试")
	}
	if err := repository.UserRepository.Update(Ctx(c), &model.User{ID: account.ID, TOTPSecret: req.Secret}); err != nil {
		return err
	}
	// 验证方式已变更：之前签发的原生客户端连接令牌作废
	service.NativeTokenService.RevokeUser(account.ID)
	return Success(c, nil)
}
