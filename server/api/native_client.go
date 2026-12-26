// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"next-terminal/server/model"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
)

// NativeClientApi 原生客户端连接令牌（见 service/native_token.go）
type NativeClientApi struct{}

type nativeTokenRequest struct {
	AccountId string `json:"accountId"`
	Protocol  string `json:"protocol"`
	// 第二因素（totp / sms / radius / webauthn），与生成 API 令牌相同；只填 totp 字段时按身份验证器处理
	TOTP string           `json:"totp"`
	Mfa  *mfaProofRequest `json:"mfa"`
}

// IssueEndpoint 为当前用户签发某个资产、某个账号的一次性连接令牌，口令只在本次响应中返回
func (api NativeClientApi) IssueEndpoint(c echo.Context) error {
	var req nativeTokenRequest
	if err := c.Bind(&req); err != nil {
		return err
	}
	account, found := GetCurrentAccount(c)
	if !found {
		return Fail(c, 401, "您的登录信息已失效，请重新登录后再试。")
	}
	method, msg := NativeStepUp(c, account, req.Mfa, req.TOTP)
	if msg != "" {
		return Fail(c, -1, msg)
	}
	issued, err := service.NativeTokenService.Issue(Ctx(c), account, service.NativeIssueInput{
		AssetId:    c.Param("id"),
		AccountId:  req.AccountId,
		Protocol:   req.Protocol,
		ClientIP:   c.RealIP(),
		LoginToken: GetToken(c),
		MfaMethod:  method,
	})
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	// 响应里有口令：不允许缓存
	c.Response().Header().Set("Cache-Control", "no-store")
	return Success(c, issued)
}

// RevokeEndpoint 作废自己签发的令牌
func (api NativeClientApi) RevokeEndpoint(c echo.Context) error {
	account, found := GetCurrentAccount(c)
	if !found {
		return Fail(c, 401, "您的登录信息已失效，请重新登录后再试。")
	}
	service.NativeTokenService.Revoke(account.ID, c.Param("name"))
	return Success(c, nil)
}

// InfoEndpoint 原生客户端是否可用（内置 SSH 是否启用）以及连接地址
func (api NativeClientApi) InfoEndpoint(c echo.Context) error {
	host, port := service.NativeSshdEndpoint()
	return Success(c, map[string]interface{}{
		"enabled": service.NativeSshdEnabled(),
		"host":    host,
		"port":    port,
	})
}

// MfaProofRequest 二次验证的证明（供数据库代理的令牌签发使用）
type MfaProofRequest = mfaProofRequest

// NativeStepUp 签发原生客户端令牌（内置 SSH 与数据库代理共用）前的二次验证：需要多因素认证的账号必须通过任一已登记方式，
// 返回通过的方式；单点登录账号按网页登录的规则豁免（方式为空）。msg 不为空时表示验证未通过
func NativeStepUp(c echo.Context, account *model.User, mfa *mfaProofRequest, totp string) (method, msg string) {
	if !service.MfaService.Required(account) || len(service.MfaService.Methods(account)) == 0 {
		return "", ""
	}
	if (mfa == nil || mfa.Method == "") && totp == "" {
		return "", "请先通过多因素认证"
	}
	if msg := stepUpCheck(c, account, mfa, totp); msg != "" {
		return "", msg
	}
	if mfa != nil && mfa.Method != "" {
		return mfa.Method, ""
	}
	return service.MfaTOTP, ""
}
