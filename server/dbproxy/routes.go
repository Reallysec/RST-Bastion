// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"context"
	"errors"
	"net"
	"slices"
	"time"

	"next-terminal/server/api"
	"next-terminal/server/app/middleware"
	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"next-terminal/server/config"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// Routes 注册数据库访问的接口。/worker 下的接口所有登录用户可用（是否能访问资产由授权决定），
// SQL 审计列表按角色菜单「SQL 日志」授权。
func Routes(e *echo.Echo) {
	worker := e.Group("/worker/db")
	{
		worker.POST("/sessions", CreateSessionEndpoint)
		worker.GET("/sessions/:id/ws", SessionWebSocketEndpoint)
		worker.GET("/proxy", ProxyInfoEndpoint)
		worker.POST("/tokens", IssueTokenEndpoint)
		worker.DELETE("/tokens", RevokeTokensEndpoint)
	}
	e.GET("/db-statements/paging", StatementPagingEndpoint, middleware.Admin)
	e.GET("/sessions/:id/db-statements/paging", StatementPagingEndpoint, middleware.Admin)
}

// ProxyInfoEndpoint 原生客户端代理的开启情况与连接地址
func ProxyInfoEndpoint(c echo.Context) error {
	return api.Success(c, maps.Map{
		"host":       proxyHost(c),
		"mysql":      listenPort(nt.MySQL),
		"postgresql": listenPort(nt.PostgreSQL),
		"redis":      listenPort(nt.Redis),
		"tls":        proxyTLS != nil,
		"ttl":        int(TokenTTL / time.Second),
		"maxUses":    TokenMaxUses,
	})
}

func proxyHost(c echo.Context) string {
	if h := config.GlobalCfg.DbProxy.Host; h != "" {
		return h
	}
	host := c.Request().Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

type tokenRequest struct {
	AssetId   string `json:"assetId"`
	AccountId string `json:"accountId"`
	// 第二因素：与内置 SSH 的原生客户端令牌、生成 API 令牌相同
	TOTP string               `json:"totp"`
	Mfa  *api.MfaProofRequest `json:"mfa"`
}

// IssueTokenEndpoint 为原生客户端签发连接令牌：POST /worker/db/tokens {assetId, accountId}
func IssueTokenEndpoint(c echo.Context) error {
	user, ok := api.GetCurrentAccount(c)
	if !ok {
		return api.Fail(c, 401, "您的登录信息已失效，请重新登录后再试。")
	}
	var req tokenRequest
	if err := c.Bind(&req); err != nil {
		return err
	}
	asset, err := repository.AssetRepository.FindById(api.Ctx(c), req.AssetId)
	if err != nil {
		return errors.New("资产不存在")
	}
	if !nt.IsDatabase(asset.Protocol) {
		return errors.New("该资产不是数据库")
	}
	port := listenPort(asset.Protocol)
	if port == 0 {
		return errors.New("管理员没有开启该类数据库的客户端代理")
	}
	// 与接入时一致：没有授权或授权未包含该账号时不签发（连接时还会再次检查）
	options, err := service.AssetAccountService.Options(api.Ctx(c), user, &asset)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(options, func(o model.AccountOption) bool { return o.ID == req.AccountId }) {
		return errors.New("您没有权限使用此账号登录该资产")
	}
	if err := service.LoginPolicyService.Check(user.ID, c.RealIP()); err != nil {
		return err
	}
	// 原生客户端可以任意读取并保存数据，与导出等同：授权策略必须允许下载（导出）。连接时还会再次检查
	export, err := exportAllowed(api.Ctx(c), user, &asset, req.AccountId)
	if err != nil {
		return err
	}
	if !export {
		return errNativeExport
	}
	// 与内置 SSH 的原生客户端令牌相同：需要多因素认证时先通过二次验证；令牌绑定签发它的网页登录会话（只接受交互式登录），
	// 该会话退出或过期、用户凭证变化时作废；被强制策略覆盖但未登记、要求登录审批而会话未经审批时不签发
	method, msg := api.NativeStepUp(c, user, req.Mfa, req.TOTP)
	if msg != "" {
		return api.Fail(c, -1, msg)
	}
	loginToken := api.GetToken(c)
	if err := service.NativeBindingCheck(user, loginToken, method, c.RealIP()); err != nil {
		return err
	}
	t, err := tokens.IssueBound(tokenBinding{userId: user.ID, loginToken: loginToken, mfaMethod: method, orgId: asset.OrgId}, asset.ID, req.AccountId, asset.Protocol)
	if err != nil {
		return err
	}
	attrs, _ := repository.AssetRepository.FindAssetAttrMapByAssetId(api.Ctx(c), asset.ID)
	return api.Success(c, maps.Map{
		"protocol":  asset.Protocol,
		"host":      proxyHost(c),
		"port":      port,
		"username":  t.ID,
		"password":  t.Secret,
		"database":  attrs[nt.DbDatabase],
		"tls":       proxyTLS != nil,
		"expiresAt": t.Expires.UnixMilli(),
		"maxUses":   TokenMaxUses,
	})
}

// RevokeTokensEndpoint 作废当前用户签发的客户端令牌：DELETE /worker/db/tokens?assetId=（为空时作废全部）。
// 已建立的连接不受影响
func RevokeTokensEndpoint(c echo.Context) error {
	user, ok := api.GetCurrentAccount(c)
	if !ok {
		return api.Fail(c, 401, "您的登录信息已失效，请重新登录后再试。")
	}
	return api.Success(c, maps.Map{"revoked": tokens.Revoke(user.ID, c.QueryParam("assetId"))})
}

// exportAllowed 用户用某个账号访问资产时授权策略是否允许下载（导出），规则与 SessionService.Create 一致：
// 按登录账号选出适用的授权（长期授权、用户组、节点与工单授权中允许该账号的一条，见 service.PickAuthorised），
// 有「资产接入」权限或授权未绑定策略时允许，绑定的策略已被删除时不允许
func exportAllowed(ctx context.Context, user *model.User, asset *model.Asset, accountId string) (bool, error) {
	if service.UserService.CanAccessAllAssets(ctx, user) {
		return true, nil
	}
	login, err := service.AssetAccountService.Resolve(ctx, asset, accountId)
	if err != nil {
		return false, err
	}
	candidates, err := service.AuthorisedService.AuthorisedCandidates(ctx, user.ID, asset.ID)
	if err != nil {
		return false, err
	}
	return downloadAllowed(candidates, login.Username, func(id string) (model.Strategy, error) {
		return repository.StrategyRepository.FindById(ctx, id)
	})
}

// downloadAllowed 在有效授权中按账号选出适用的一条，返回其授权策略是否允许下载
func downloadAllowed(candidates []model.Authorised, username string, strategy func(id string) (model.Strategy, error)) (bool, error) {
	authorised := service.PickAuthorised(candidates, username)
	if authorised == nil {
		return false, errors.New("您没有权限使用此账号登录该资产")
	}
	if authorised.StrategyId == "" {
		return true, nil
	}
	s, err := strategy(authorised.StrategyId)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, nil
		}
		return false, err
	}
	return s.Download != nil && *s.Download, nil
}
