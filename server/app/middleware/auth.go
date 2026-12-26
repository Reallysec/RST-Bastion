// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package middleware

import (
	"context"
	"next-terminal/server/common/nt"
	"next-terminal/server/repository"
	"strings"

	"next-terminal/server/api"
	"next-terminal/server/dto"
	"next-terminal/server/global/cache"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
	"github.com/ucarion/urlpath"
)

// anonymousPaths 精确匹配；anonymousPrefixes 按路径段前缀匹配（"/static" 只匹配 "/static" 与 "/static/..."）。
var anonymousPaths = map[string]struct{}{"/": {}, "/login": {}, "/favicon.ico": {}, "/logo.svg": {}, "/branding": {}, "/healthz": {},
	"/oidc/info": {}, "/oidc/authorize": {}, "/oidc/callback": {}, "/oidc/exchange": {}}
var anonymousPrefixes = []string{"/static"}

// AllowAnonymous 把前端构建产物根目录下的文件（favicon 等）加入匿名访问路径，启动时调用一次
func AllowAnonymous(paths map[string]bool) {
	for p := range paths {
		anonymousPaths[p] = struct{}{}
	}
}

// hasPathPrefix 判断 p 是否等于 prefix 或位于其子路径下。
func hasPathPrefix(p, prefix string) bool {
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

var allowUrls = []urlpath.Path{
	urlpath.New("/account/info"),
	urlpath.New("/sessions"),
	urlpath.New("/sessions/:id/tunnel"),
	urlpath.New("/sessions/:id/connect"),
	urlpath.New("/sessions/:id/cancel"),
	urlpath.New("/sessions/:id/resize"),
	urlpath.New("/sessions/:id/stats"),
	urlpath.New("/sessions/:id/ls"),
	urlpath.New("/sessions/:id/download"),
	urlpath.New("/sessions/:id/upload"),
	urlpath.New("/sessions/:id/edit"),
	urlpath.New("/sessions/:id/mkdir"),
	urlpath.New("/sessions/:id/rm"),
	urlpath.New("/sessions/:id/rename"),
	urlpath.New("/sessions/:id/ssh"),
	// 会话共享：所有者管理自己会话的共享、被邀请的用户加入（接口内校验会话归属与邀请名单）
	urlpath.New("/sessions/:id/shares"),
	urlpath.New("/sessions/:id/shares/:shareId/revoke"),
	urlpath.New("/sessions/:id/shares/:shareId/control"),
	urlpath.New("/sessions/:id/shares/participants/:pid/kick"),
	urlpath.New("/session-shares/users"),
	urlpath.New("/session-shares/invitations"),
	urlpath.New("/session-shares/resolve"),
	urlpath.New("/session-shares/:id/ssh"),
	urlpath.New("/session-shares/:id/tunnel"),
}

// passwordChangeRoutes 需要先改密的用户仍可访问的接口
var passwordChangeRoutes = map[string]bool{
	"/account/info":            true,
	"/account/change-password": true,
	"/account/logout":          true,
}

func Auth(next echo.HandlerFunc) echo.HandlerFunc {

	return func(c echo.Context) error {

		// 按路由实际匹配到的模板（如 /sessions/:id/ssh）判断，而不是解码后的 URL.Path：
		// echo 按 RawPath 路由，"/sessions/<id>,x%2Fssh" 解码后像接入接口而被放行，实际却命中 DELETE /sessions/:id
		uri := c.Path()
		if uri == "" {
			uri = c.Request().URL.Path
		}
		// 路由拦截 - 登录身份、资源权限判断等
		if _, ok := anonymousPaths[uri]; ok {
			return next(c)
		}
		for _, prefix := range anonymousPrefixes {
			if hasPathPrefix(uri, prefix) {
				return next(c)
			}
		}

		token := api.GetToken(c)
		if token == "" {
			return api.Fail(c, 401, "您的登录信息已失效，请重新登录后再试。")
		}

		v, found := cache.TokenManager.Get(token)
		if !found && service.AccessTokenService.Lookup(token) {
			v, found = cache.TokenManager.Get(token)
		}
		if !found {
			return api.Fail(c, 401, "您的登录信息已失效，请重新登录后再试。")
		}

		authorization, ok := v.(dto.Authorization)
		if !ok || authorization.User == nil {
			return api.Fail(c, 401, "您的登录信息已失效，请重新登录后再试。")
		}

		// 每次请求重新读取用户，角色、类型、状态的变更立即生效；用户被删除或停用时令牌立即失效
		user, err := repository.UserRepository.FindById(context.TODO(), authorization.User.ID)
		if err != nil || user.Status == nt.StatusDisabled {
			cache.TokenManager.Delete(token)
			return api.Fail(c, 401, "您的登录信息已失效，请重新登录后再试。")
		}
		authorization.User = &user
		// API 访问令牌长期有效、不经过登录流程，每次请求按登录策略（IP、时间段）检查
		if authorization.Type == nt.AccessToken {
			if err := service.LoginPolicyService.Check(user.ID, c.RealIP()); err != nil {
				return api.Fail(c, 403, err.Error())
			}
		}
		// ---- 工单审批：登录策略要求审批的用户不能使用访问令牌，“记住登录”不生效（见 docs/DEPLOY.md） ----
		if authorization.Type == nt.AccessToken || authorization.Remember {
			if service.LoginReviewRequired(&user, c.RealIP()) {
				if authorization.Type == nt.AccessToken {
					return api.Fail(c, 403, "登录策略要求审批，不能使用访问令牌")
				}
				authorization.Remember = false
			}
		}

		// 必须先修改密码（被要求改密或已过期）的登录令牌，只能读取账号信息、改密和退出
		if authorization.Type == nt.LoginToken && !passwordChangeRoutes[uri] && service.PasswordPolicyService.MustChange(&user) {
			return api.Fail(c, 403, "密码已过期或需要修改，请先修改密码")
		}
		// 管理员要求多因素认证但还没有可用验证方式的登录令牌：只能登记验证方式（见 mfa.go）
		if authorization.Type == nt.LoginToken && !mfaSetupRoutes[uri] && service.MfaService.NeedsSetup(&user) {
			return api.Fail(c, 403, "管理员要求开启多因素认证，请先完成设置")
		}
		// 开启强制策略后，还没有验证方式的用户此前生成的 API 令牌暂停使用，登记验证方式后恢复
		if authorization.Type == nt.AccessToken && service.MfaService.NeedsSetup(&user) {
			return api.Fail(c, 403, "管理员要求开启多因素认证，请先登录网页完成设置")
		}

		// 令牌安全（见 api/token_cookie.go）：登录令牌经请求头鉴权成功后下发 HttpOnly Cookie，
		// 供 WebSocket 与文件下载使用，令牌不再出现在 URL 中
		if authorization.Type == nt.LoginToken {
			api.SyncTokenCookie(c, token, authorization.Remember)
		}

		switch {
		case strings.EqualFold(nt.LoginToken, authorization.Type) && authorization.Remember:
			// 记住登录有效期两周
			cache.TokenManager.Set(token, authorization, cache.RememberMeExpiration)
		case strings.EqualFold(nt.LoginToken, authorization.Type):
			cache.TokenManager.Set(token, authorization, cache.NotRememberExpiration)
		default:
			cache.TokenManager.Set(token, authorization, cache.NoExpiration)
		}

		// ---- 多组织：确定当前组织，写入请求上下文（docs/MULTI_ORG.md 3.1）----
		orgId, all, err := resolveOrg(c, uri, &user)
		if err != nil {
			return api.Fail(c, 403, err.Error())
		}
		c.SetRequest(c.Request().WithContext(service.OrgService.Context(c.Request().Context(), orgId, all)))
		c.Set(orgContextKey, orgId)

		if hasPathPrefix(uri, "/account") {
			return next(c)
		}
		// 没有任何可用组织的用户只能访问个人中心
		if orgId == "" && !all {
			return api.Fail(c, 403, "您还不是任何组织的成员，请联系管理员")
		}
		if hasPathPrefix(uri, "/worker") {
			return next(c)
		}

		// 放行接入相关接口
		for _, url := range allowUrls {
			_, ok := url.Match(uri)
			if ok {
				return next(c)
			}
		}

		account, _ := api.GetCurrentAccount(c)

		if service.UserService.IsSuperAdmin(account.ID) {
			return next(c)
		}
		if ownStorageFileOp(uri, c.Param("storageId"), account.ID) {
			return next(c)
		}
		// 当前组织内的有效菜单：系统级角色全部生效，组织内角色不含系统级菜单（每次请求读取，角色变更立即生效）
		urlPath := uri
		for menu := range service.RoleService.EffectiveMenus(c.Request().Context(), account.ID) {
			for _, perm := range service.MenuService.GetPermissionByMenu(menu) {
				if perm.Allows(c.Request().Method, urlPath) {
					return next(c)
				}
			}
		}
		return api.Fail(c, 403, "permission denied")
	}
}

func Admin(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {

		account, found := api.GetCurrentAccount(c)
		if !found {
			return api.Fail(c, 401, "您的登录信息已失效，请重新登录后再试。")
		}

		if account.Type != nt.TypeAdmin {
			return api.Fail(c, 403, "permission denied.")
		}

		return next(c)
	}
}

// storageFileOps 文件空间内的文件操作接口
var storageFileOps = map[string]struct{}{"ls": {}, "download": {}, "upload": {}, "mkdir": {}, "rm": {}, "rename": {}, "edit": {}}
var storageFileOpPath = urlpath.New("/storages/:storageId/:op")

// ownStorageFileOp 用户操作自己名下的文件空间（“我的文件”）不需要角色授权。
// 原实现中普通用户没有任何角色，访问 /storages/... 一律 403，“我的文件”页面实际不可用。
// 这里只放行空间所有者本人；管理员浏览他人空间仍需“磁盘空间-浏览”权限。
func ownStorageFileOp(uri, storageId, userId string) bool {
	m, ok := storageFileOpPath.Match(uri)
	if !ok {
		return false
	}
	if _, ok := storageFileOps[m.Params["op"]]; !ok {
		return false
	}
	storage, err := repository.StorageRepository.FindById(context.Background(), storageId)
	return err == nil && storage.Owner == userId
}

// ---- 工单审批：登录审批的轮询，凭登录时返回的一次性口令 ----
func init() { anonymousPaths["/login/review"] = struct{}{} }
