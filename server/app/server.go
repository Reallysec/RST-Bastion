// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package app

import (
	"io/fs"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"next-terminal/server/api"
	"next-terminal/server/api/worker"
	mw "next-terminal/server/app/middleware"
	"next-terminal/server/config"
	"next-terminal/server/dbproxy"
	"next-terminal/server/edition"
	"next-terminal/server/log"
	"next-terminal/server/resource"

	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)

func getFS(useOS bool) fs.FS {
	if useOS {
		log.Debug("using live mode")
		return os.DirFS("server/resource/build")
	}

	log.Debug("using embed mode")
	fsys, err := fs.Sub(resource.Resource, "build")
	if err != nil {
		panic(err)
	}

	return fsys
}

func setupRoutes() *echo.Echo {

	e := echo.New()
	e.HideBanner = true
	e.IPExtractor = newIPExtractor(config.GlobalCfg.Server.TrustedProxies)
	//e.Logger = log.GetEchoLogger()
	//e.Use(log.Hook())

	fsys := getFS(config.GlobalCfg.Debug)
	rootFiles := rootFileSet(fsys)
	mw.AllowAnonymous(rootFiles)
	// 接口统一走 /api 前缀；浏览器页面跳转返回 index.html（见 spa.go）
	e.Pre(routeRequest(rootFiles))

	static := staticHandler(fsys)
	e.GET("/", indexHandler(fsys))
	e.GET("/static/*", static)
	for p := range rootFiles {
		e.GET(p, static)
	}
	e.GET("/branding", api.Branding)
	e.GET("/healthz", api.Healthz)

	// 慢速攻击：请求头必须在 15 秒内发完；空闲的 keep-alive 连接 2 分钟后关闭。
	// 不设 ReadTimeout/WriteTimeout：WebSocket 会话和大文件传输需要长连接
	e.Server.ReadHeaderTimeout = 15 * time.Second
	e.Server.IdleTimeout = 2 * time.Minute
	e.TLSServer.ReadHeaderTimeout = 15 * time.Second
	e.TLSServer.IdleTimeout = 2 * time.Minute
	e.Use(middleware.Recover())
	// 安全响应头：禁止被其他站点嵌入（点击劫持）、禁止 MIME 嗅探。
	// HSTS 由 api.HSTS 发送：Secure 中间件判断 HTTPS 时无条件信任 X-Forwarded-Proto
	e.Use(middleware.SecureWithConfig(middleware.SecureConfig{
		ContentTypeNosniff:    "nosniff",
		XFrameOptions:         "DENY",
		ContentSecurityPolicy: "frame-ancestors 'none'",
		ReferrerPolicy:        "same-origin",
	}))
	e.Use(api.HSTS)
	// 分页参数统一限制：pageSize 在 1–1000 之间（原实现 pageSize=-1 会让 gorm Limit(-1) 返回全部记录）
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			q := c.QueryParams()
			if v := q.Get("pageSize"); v != "" {
				if n, err := strconv.Atoi(v); err != nil || n < 1 {
					q.Set("pageSize", "10")
				} else if n > 1000 {
					q.Set("pageSize", "1000")
				}
			}
			if v := q.Get("pageIndex"); v != "" {
				if n, err := strconv.Atoi(v); err != nil || n < 1 {
					q.Set("pageIndex", "1")
				}
			}
			return next(c)
		}
	})
	// 请求体大小限制（原实现不限制，未登录也能用超大请求耗尽内存）：文件上传、升级包流式落盘，不在这里限制；
	// 备份恢复、资产导入单独放宽到 64MB，其余接口 4MB
	e.Use(middleware.BodyLimitWithConfig(middleware.BodyLimitConfig{
		Limit: "4M",
		Skipper: func(c echo.Context) bool {
			p := c.Path()
			return strings.HasSuffix(p, "/upload") || p == "/upgrade/package" || p == "/backup/import" || p == "/assets/import"
		},
	}))
	if len(config.GlobalCfg.Server.CorsOrigins) > 0 {
		e.Use(middleware.CORSWithConfig(middleware.CORSConfig{
			Skipper:      middleware.DefaultSkipper,
			AllowOrigins: config.GlobalCfg.Server.CorsOrigins,
			AllowMethods: []string{http.MethodGet, http.MethodHead, http.MethodPut, http.MethodPatch, http.MethodPost, http.MethodDelete},
		}))
	}
	e.Use(mw.ErrorHandler)
	e.Use(mw.TcpWall)
	e.Use(mw.Auth)
	//e.Use(RBAC)
	e.Use(middleware.Gzip())
	// 在 Auth、Gzip 之后：需要当前用户，并读取未压缩的响应判断操作结果
	e.Use(mw.OperationLog)

	accountApi := new(api.AccountApi)
	guacamoleApi := new(api.GuacamoleApi)
	webTerminalApi := new(api.WebTerminalApi)
	UserApi := new(api.UserApi)
	UserGroupApi := new(api.UserGroupApi)
	AssetApi := new(api.AssetApi)
	CommandApi := new(api.CommandApi)
	CredentialApi := new(api.CredentialApi)
	SessionApi := new(api.SessionApi)
	LoginLogApi := new(api.LoginLogApi)
	PropertyApi := new(api.PropertyApi)
	OverviewApi := new(api.OverviewApi)
	JobApi := new(api.JobApi)
	SecurityApi := new(api.SecurityApi)
	StorageApi := new(api.StorageApi)
	StrategyApi := new(api.StrategyApi)
	AccessGatewayApi := new(api.AccessGatewayApi)
	BackupApi := new(api.BackupApi)
	LicenseApi := new(api.LicenseApi)
	UpgradeApi := new(api.UpgradeApi)
	RoleApi := new(api.RoleApi)
	LoginPolicyApi := new(api.LoginPolicyApi)
	StorageLogApi := new(api.StorageLogApi)
	SessionCommandApi := new(api.SessionCommandApi)
	AuthorisedApi := new(api.AuthorisedApi)

	e.POST("/login", accountApi.LoginEndpoint)

	// LDAP 测试连接、立即同步
	ldapApi := new(api.LdapApi)
	e.POST("/ldap-test", ldapApi.LdapTestEndpoint, mw.Admin)
	e.POST("/ldap-user-sync", ldapApi.LdapSyncEndpoint, mw.Admin)

	account := e.Group("/account")
	{
		account.GET("/info", accountApi.InfoEndpoint)
		account.GET("/storage", accountApi.AccountStorageEndpoint)
		account.POST("/logout", accountApi.LogoutEndpoint)
		account.POST("/change-password", accountApi.ChangePasswordEndpoint)
		account.GET("/reload-totp", accountApi.ReloadTOTPEndpoint)
		account.POST("/reset-totp", accountApi.ResetTOTPEndpoint)
		account.POST("/confirm-totp", accountApi.ConfirmTOTPEndpoint)
		account.GET("/access-token", accountApi.AccessTokenGetEndpoint)
		account.POST("/access-token", accountApi.AccessTokenGenEndpoint)
		account.DELETE("/access-token", accountApi.AccessTokenDelEndpoint)
		// 内置 SSH 公钥登录用的个人公钥
		account.GET("/public-keys", accountApi.PublicKeyListEndpoint)
		account.POST("/public-keys", accountApi.PublicKeyAddEndpoint)
		account.DELETE("/public-keys/:id", accountApi.PublicKeyDelEndpoint)
	}

	// 多因素认证：登录第二步、通行密钥免密登录（匿名）、个人中心登记
	{
		e.GET("/login/options", accountApi.LoginOptionsEndpoint)
		e.POST("/login/mfa", accountApi.LoginMfaEndpoint)
		e.POST("/login/mfa/sms", accountApi.LoginMfaSmsEndpoint)
		e.POST("/login/mfa/webauthn", accountApi.LoginMfaWebauthnEndpoint)
		e.POST("/login/passkey/begin", accountApi.PasskeyBeginEndpoint)
		e.POST("/login/passkey/finish", accountApi.PasskeyFinishEndpoint)
		account.GET("/mfa", accountApi.MfaStatusEndpoint)
		account.GET("/mfa/enforce-preview", accountApi.MfaEnforcePreviewEndpoint)
		account.POST("/mfa/sms", accountApi.MfaSmsEndpoint)
		account.POST("/mfa/webauthn", accountApi.MfaWebauthnEndpoint)
		account.POST("/webauthn/register/begin", accountApi.WebauthnRegisterBeginEndpoint)
		account.POST("/webauthn/register/finish", accountApi.WebauthnRegisterFinishEndpoint)
		account.POST("/webauthn/:id/delete", accountApi.WebauthnDeleteEndpoint)
		account.POST("/phone/code", accountApi.PhoneCodeEndpoint)
		account.POST("/phone", accountApi.PhoneEndpoint)
	}

	_worker := e.Group("/worker")
	{
		commands := _worker.Group("/commands")
		{
			workerCommandApi := new(worker.WorkCommandApi)
			commands.GET("", workerCommandApi.CommandAllEndpoint)
			commands.GET("/paging", workerCommandApi.CommandPagingEndpoint)
			commands.POST("", workerCommandApi.CommandCreateEndpoint)
			commands.PUT("/:id", workerCommandApi.CommandUpdateEndpoint)
			commands.DELETE("/:id", workerCommandApi.CommandDeleteEndpoint)
			commands.GET("/:id", workerCommandApi.CommandGetEndpoint)
		}

		assets := _worker.Group("/assets")
		{
			workAssetApi := new(worker.WorkAssetApi)
			assets.GET("/paging", workAssetApi.PagingEndpoint)
			assets.GET("/tags", workAssetApi.TagsEndpoint)
			// 接入前选择账号（管理员与普通用户共用，按授权过滤）
			assets.GET("/:id/accounts", new(api.AssetAccountApi).OptionsEndpoint)
		}
	}

	users := e.Group("/users", mw.Admin)
	{
		users.GET("", UserApi.AllEndpoint)
		users.GET("/paging", UserApi.PagingEndpoint)
		users.POST("", UserApi.CreateEndpoint)
		users.PUT("/:id", UserApi.UpdateEndpoint)
		users.PATCH("/:id/status", UserApi.UpdateStatusEndpoint)
		users.DELETE("/:id", UserApi.DeleteEndpoint)
		users.GET("/:id", UserApi.GetEndpoint)
		users.POST("/:id/change-password", UserApi.ChangePasswordEndpoint)
		users.POST("/:id/reset-totp", UserApi.ResetTotpEndpoint)
	}
	// 用户登记的 SSH 公钥（管理员查看、删除）
	users.GET("/:id/public-keys", UserApi.PublicKeyListEndpoint)
	users.DELETE("/:id/public-keys/:keyId", UserApi.PublicKeyDelEndpoint)

	userGroups := e.Group("/user-groups", mw.Admin)
	{
		userGroups.POST("", UserGroupApi.UserGroupCreateEndpoint)
		userGroups.GET("", UserGroupApi.UserGroupAllEndpoint)
		userGroups.GET("/paging", UserGroupApi.UserGroupPagingEndpoint)
		userGroups.PUT("/:id", UserGroupApi.UserGroupUpdateEndpoint)
		userGroups.DELETE("/:id", UserGroupApi.UserGroupDeleteEndpoint)
		userGroups.GET("/:id", UserGroupApi.UserGroupGetEndpoint)
	}

	assets := e.Group("/assets", mw.Admin)
	{
		assets.GET("", AssetApi.AssetAllEndpoint)
		assets.POST("", AssetApi.AssetCreateEndpoint)
		assets.POST("/import", AssetApi.AssetImportEndpoint, middleware.BodyLimit("64M"))
		assets.GET("/paging", AssetApi.AssetPagingEndpoint)
		assets.POST("/:id/tcping", AssetApi.AssetTcpingEndpoint)
		assets.PUT("/:id", AssetApi.AssetUpdateEndpoint)
		assets.GET("/:id", AssetApi.AssetGetEndpoint)
		assets.DELETE("/:id", AssetApi.AssetDeleteEndpoint)
		assets.DELETE("/:id/host-key", AssetApi.AssetResetHostKeyEndpoint)
		assets.GET("/:id/host-key", AssetApi.AssetHostKeyEndpoint)
		assets.POST("/:id/change-owner", AssetApi.AssetChangeOwnerEndpoint)
		assetAccountApi := new(api.AssetAccountApi)
		assets.GET("/:id/accounts", assetAccountApi.ListEndpoint)
		assets.POST("/:id/accounts", assetAccountApi.CreateEndpoint)
		assets.PUT("/:id/accounts/:accountId", assetAccountApi.UpdateEndpoint)
		assets.DELETE("/:id/accounts/:accountId", assetAccountApi.DeleteEndpoint)
	}

	assetNodeApi := new(api.AssetNodeApi)
	assetNodes := e.Group("/asset-nodes", mw.Admin)
	{
		assetNodes.GET("", assetNodeApi.TreeEndpoint)
		assetNodes.POST("", assetNodeApi.CreateEndpoint)
		assetNodes.PUT("/:id", assetNodeApi.UpdateEndpoint)
		assetNodes.DELETE("/:id", assetNodeApi.DeleteEndpoint)
	}

	e.GET("/tags", AssetApi.AssetTagsEndpoint)

	commands := e.Group("/commands", mw.Admin)
	{
		commands.GET("", CommandApi.CommandAllEndpoint)
		commands.GET("/paging", CommandApi.CommandPagingEndpoint)
		commands.POST("", CommandApi.CommandCreateEndpoint)
		commands.PUT("/:id", CommandApi.CommandUpdateEndpoint)
		commands.DELETE("/:id", CommandApi.CommandDeleteEndpoint)
		commands.GET("/:id", CommandApi.CommandGetEndpoint)
		commands.POST("/:id/change-owner", CommandApi.CommandChangeOwnerEndpoint, mw.Admin)
	}

	credentials := e.Group("/credentials", mw.Admin)
	{
		credentials.GET("", CredentialApi.CredentialAllEndpoint)
		credentials.GET("/paging", CredentialApi.CredentialPagingEndpoint)
		credentials.POST("", CredentialApi.CredentialCreateEndpoint)
		credentials.PUT("/:id", CredentialApi.CredentialUpdateEndpoint)
		credentials.DELETE("/:id", CredentialApi.CredentialDeleteEndpoint)
		credentials.GET("/:id", CredentialApi.CredentialGetEndpoint)
		credentials.POST("/:id/change-owner", CredentialApi.CredentialChangeOwnerEndpoint)
	}

	sessions := e.Group("/sessions")
	{
		sessions.GET("/paging", mw.Admin(SessionApi.SessionPagingEndpoint))
		sessions.POST("/:id/disconnect", mw.Admin(SessionApi.SessionDisconnectEndpoint))
		sessions.DELETE("/:id", mw.Admin(SessionApi.SessionDeleteEndpoint))
		sessions.GET("/:id/recording", mw.Admin(SessionApi.SessionRecordingEndpoint))
		sessions.GET("/:id", mw.Admin(SessionApi.SessionGetEndpoint))
		sessions.POST("/:id/reviewed", mw.Admin(SessionApi.SessionReviewedEndpoint))
		sessions.POST("/:id/unreviewed", mw.Admin(SessionApi.SessionUnViewedEndpoint))
		sessions.POST("/clear", mw.Admin(SessionApi.SessionClearEndpoint))
		sessions.POST("/reviewed", mw.Admin(SessionApi.SessionReviewedAllEndpoint))
		sessions.GET("/:id/commands/paging", mw.Admin(SessionCommandApi.SessionPagingEndpoint))
		sessions.GET("/:id/recording/download", mw.Admin(SessionApi.SessionRecordingDownloadEndpoint))

		sessions.POST("", SessionApi.SessionCreateEndpoint)
		sessions.POST("/:id/connect", SessionApi.SessionConnectEndpoint)
		sessions.POST("/:id/cancel", SessionApi.SessionCancelEndpoint)
		sessions.GET("/:id/tunnel", guacamoleApi.Guacamole)
		sessions.GET("/:id/tunnel-monitor", guacamoleApi.GuacamoleMonitor)
		sessions.GET("/:id/ssh", webTerminalApi.SshEndpoint)
		sessions.GET("/:id/ssh-monitor", webTerminalApi.SshMonitorEndpoint)
		sessions.POST("/:id/resize", SessionApi.SessionResizeEndpoint)
		sessions.GET("/:id/stats", SessionApi.SessionStatsEndpoint)

		sessions.POST("/:id/ls", SessionApi.SessionLsEndpoint)
		sessions.GET("/:id/download", SessionApi.SessionDownloadEndpoint)
		sessions.POST("/:id/upload", SessionApi.SessionUploadEndpoint)
		sessions.POST("/:id/edit", SessionApi.SessionEditEndpoint)
		sessions.POST("/:id/mkdir", SessionApi.SessionMkDirEndpoint)
		sessions.POST("/:id/rm", SessionApi.SessionRmEndpoint)
		sessions.POST("/:id/rename", SessionApi.SessionRenameEndpoint)
	}

	loginLogs := e.Group("login-logs", mw.Admin)
	{
		loginLogs.GET("/paging", LoginLogApi.LoginLogPagingEndpoint)
		loginLogs.DELETE("/:id", LoginLogApi.LoginLogDeleteEndpoint)
		loginLogs.POST("/:id/logout", LoginLogApi.LoginLogLogoutEndpoint)
		loginLogs.POST("/clear", LoginLogApi.LoginLogClearEndpoint)
	}

	operationLogApi := new(api.OperationLogApi)
	// 操作日志只能查看和导出，不提供删除接口
	operationLogs := e.Group("operation-logs", mw.Admin)
	{
		operationLogs.GET("/paging", operationLogApi.PagingEndpoint)
		operationLogs.GET("/export", operationLogApi.ExportEndpoint)
	}

	// 改密日志（只读，不提供删除）
	passwordChangeLogApi := new(api.PasswordChangeLogApi)
	passwordChangeLogs := e.Group("password-change-logs", mw.Admin)
	{
		passwordChangeLogs.GET("/paging", passwordChangeLogApi.PagingEndpoint)
		passwordChangeLogs.GET("/export", passwordChangeLogApi.ExportEndpoint)
	}

	storageLogs := e.Group("storage-logs", mw.Admin)
	{
		storageLogs.GET("/paging", StorageLogApi.PagingEndpoint)
		storageLogs.DELETE("/:id", StorageLogApi.DeleteEndpoint)
		storageLogs.POST("/clear", StorageLogApi.ClearEndpoint)
	}

	e.GET("/session-commands/paging", SessionCommandApi.PagingEndpoint, mw.Admin)

	properties := e.Group("properties", mw.Admin)
	{
		properties.GET("", PropertyApi.PropertyGetEndpoint)
		properties.PUT("", PropertyApi.PropertyUpdateEndpoint)
	}

	overview := e.Group("overview", mw.Admin)
	{
		overview.GET("/counter", OverviewApi.OverviewCounterEndPoint)
		overview.GET("/asset", OverviewApi.OverviewAssetEndPoint)
		overview.GET("/date-counter", OverviewApi.OverviewDateCounterEndPoint)
		overview.GET("/ps", OverviewApi.OverviewPS)
	}

	jobs := e.Group("/jobs", mw.Admin)
	{
		jobs.POST("", JobApi.JobCreateEndpoint)
		jobs.GET("/paging", JobApi.JobPagingEndpoint)
		jobs.PUT("/:id", JobApi.JobUpdateEndpoint)
		jobs.POST("/:id/change-status", JobApi.JobChangeStatusEndpoint)
		jobs.POST("/:id/exec", JobApi.JobExecEndpoint)
		jobs.DELETE("/:id", JobApi.JobDeleteEndpoint)
		jobs.GET("/:id", JobApi.JobGetEndpoint)

		jobs.GET("/:id/logs/paging", JobApi.JobGetLogsEndpoint)
		jobs.DELETE("/:id/logs", JobApi.JobDeleteLogsEndpoint)
	}

	securities := e.Group("/securities", mw.Admin)
	{
		securities.POST("", SecurityApi.SecurityCreateEndpoint)
		securities.GET("/paging", SecurityApi.SecurityPagingEndpoint)
		securities.PUT("/:id", SecurityApi.SecurityUpdateEndpoint)
		securities.DELETE("/:id", SecurityApi.SecurityDeleteEndpoint)
		securities.GET("/:id", SecurityApi.SecurityGetEndpoint)
	}

	storages := e.Group("/storages")
	{
		storages.GET("/paging", StorageApi.StoragePagingEndpoint, mw.Admin)
		storages.POST("", StorageApi.StorageCreateEndpoint, mw.Admin)
		storages.DELETE("/:id", StorageApi.StorageDeleteEndpoint, mw.Admin)
		storages.PUT("/:id", StorageApi.StorageUpdateEndpoint, mw.Admin)
		storages.GET("/shares", StorageApi.StorageSharesEndpoint, mw.Admin)
		storages.GET("/:id", StorageApi.StorageGetEndpoint, mw.Admin)

		storages.POST("/:storageId/ls", StorageApi.StorageLsEndpoint)
		storages.GET("/:storageId/download", StorageApi.StorageDownloadEndpoint)
		storages.POST("/:storageId/upload", StorageApi.StorageUploadEndpoint)
		storages.POST("/:storageId/mkdir", StorageApi.StorageMkDirEndpoint)
		storages.POST("/:storageId/rm", StorageApi.StorageRmEndpoint)
		storages.POST("/:storageId/rename", StorageApi.StorageRenameEndpoint)
		storages.POST("/:storageId/edit", StorageApi.StorageEditEndpoint)
	}

	commandFilterApi := new(api.CommandFilterApi)
	commandFilters := e.Group("/command-filters", mw.Admin)
	{
		commandFilters.GET("", commandFilterApi.AllEndpoint)
		commandFilters.GET("/paging", commandFilterApi.PagingEndpoint)
		commandFilters.POST("", commandFilterApi.CreateEndpoint)
		commandFilters.GET("/:id", commandFilterApi.GetEndpoint)
		commandFilters.PUT("/:id", commandFilterApi.UpdateEndpoint)
		commandFilters.DELETE("/:id", commandFilterApi.DeleteEndpoint)
	}
	commandFilterRules := e.Group("/command-filter-rules", mw.Admin)
	{
		commandFilterRules.POST("", commandFilterApi.RuleCreateEndpoint)
		commandFilterRules.GET("/:id", commandFilterApi.RuleGetEndpoint)
		commandFilterRules.PUT("/:id", commandFilterApi.RuleUpdateEndpoint)
		commandFilterRules.DELETE("/:id", commandFilterApi.RuleDeleteEndpoint)
	}

	strategies := e.Group("/strategies", mw.Admin)
	{
		strategies.GET("", StrategyApi.StrategyAllEndpoint)
		strategies.GET("/paging", StrategyApi.StrategyPagingEndpoint)
		strategies.POST("", StrategyApi.StrategyCreateEndpoint)
		strategies.DELETE("/:id", StrategyApi.StrategyDeleteEndpoint)
		strategies.PUT("/:id", StrategyApi.StrategyUpdateEndpoint)
		strategies.GET("/:id", StrategyApi.GetEndpoint)
	}

	accessGateways := e.Group("/access-gateways", mw.Admin)
	{
		accessGateways.GET("", AccessGatewayApi.AccessGatewayAllEndpoint)
		accessGateways.POST("", AccessGatewayApi.AccessGatewayCreateEndpoint)
		accessGateways.GET("/paging", AccessGatewayApi.AccessGatewayPagingEndpoint)
		accessGateways.PUT("/:id", AccessGatewayApi.AccessGatewayUpdateEndpoint)
		accessGateways.DELETE("/:id", AccessGatewayApi.AccessGatewayDeleteEndpoint)
		accessGateways.DELETE("/:id/host-key", AccessGatewayApi.AccessGatewayResetHostKeyEndpoint)
		accessGateways.GET("/:id/host-key", AccessGatewayApi.AccessGatewayHostKeyEndpoint)
		accessGateways.GET("/:id", AccessGatewayApi.AccessGatewayGetEndpoint)
	}

	backup := e.Group("/backup", mw.Admin)
	{
		backup.POST("/export", BackupApi.BackupExportEndpoint)
		backup.POST("/import", BackupApi.BackupImportEndpoint, middleware.BodyLimit("64M"))
	}

	edition.MountRoutes(e)

	licenses := e.Group("/license", mw.Admin)
	{
		licenses.GET("", LicenseApi.LicenseGetEndpoint)
	}

	upgrades := e.Group("/upgrade", mw.Admin)
	{
		upgrades.GET("", UpgradeApi.UpgradeGetEndpoint)
		upgrades.GET("/notice", UpgradeApi.UpgradeNoticeEndpoint)
		upgrades.POST("", UpgradeApi.UpgradeStartEndpoint)
		upgrades.POST("/ack", UpgradeApi.UpgradeAckEndpoint)
		upgrades.POST("/check", UpgradeApi.UpgradeCheckEndpoint)
		upgrades.POST("/package", UpgradeApi.UpgradePackageEndpoint)
		upgrades.DELETE("/package", UpgradeApi.UpgradePackageDeleteEndpoint)
	}

	// 当前用户可用的组织；切换与管理在企业版里（docs/MULTI_ORG.md）
	account.GET("/orgs", accountApi.MyOrgsEndpoint)

	roles := e.Group("/roles", mw.Admin)
	{
		roles.GET("", RoleApi.AllEndpoint)
		roles.GET("/paging", RoleApi.PagingEndpoint)
		roles.GET("/:id", RoleApi.GetEndpoint)
		roles.POST("", RoleApi.CreateEndpoint)
		roles.DELETE("/:id", RoleApi.DeleteEndpoint)
		roles.PUT("/:id", RoleApi.UpdateEndpoint)
	}

	loginPolicies := e.Group("/login-policies", mw.Admin)
	{
		loginPolicies.GET("/paging", LoginPolicyApi.PagingEndpoint)
		loginPolicies.GET("/:id", LoginPolicyApi.GetEndpoint)
		loginPolicies.GET("/:id/users/paging", LoginPolicyApi.GetUserPageEndpoint)
		loginPolicies.GET("/:id/users/id", LoginPolicyApi.GetUserIdEndpoint)
		loginPolicies.POST("", LoginPolicyApi.CreateEndpoint)
		loginPolicies.DELETE("/:id", LoginPolicyApi.DeleteEndpoint)
		loginPolicies.PUT("/:id", LoginPolicyApi.UpdateEndpoint)
		loginPolicies.POST("/:id/bind", LoginPolicyApi.BindEndpoint)
		loginPolicies.POST("/:id/unbind", LoginPolicyApi.UnbindEndpoint)
	}

	authorised := e.Group("/authorised", mw.Admin)
	{
		authorised.GET("/assets/paging", AuthorisedApi.PagingAsset)
		authorised.GET("/users/paging", AuthorisedApi.PagingUser)
		authorised.GET("/user-groups/paging", AuthorisedApi.PagingUserGroup)
		authorised.GET("/selected", AuthorisedApi.Selected)
		authorised.POST("/assets", AuthorisedApi.AuthorisedAssets)
		authorised.POST("/users", AuthorisedApi.AuthorisedUsers)
		authorised.POST("/user-groups", AuthorisedApi.AuthorisedUserGroups)
		authorised.GET("/nodes/paging", AuthorisedApi.PagingNode)
		authorised.POST("/nodes", AuthorisedApi.AuthorisedNodes)
		authorised.DELETE("/:id", AuthorisedApi.Delete)
	}

	// 原生客户端连接令牌：/worker 下登录用户都可访问，签发时按资产授权与账号检查
	nativeClientApi := new(api.NativeClientApi)
	_worker.GET("/native-client", nativeClientApi.InfoEndpoint)
	_worker.POST("/assets/:id/native-tokens", nativeClientApi.IssueEndpoint)
	_worker.DELETE("/native-tokens/:name", nativeClientApi.RevokeEndpoint)

	// 录像对象存储
	objectStorageApi := new(api.ObjectStorageApi)
	objectStorage := e.Group("/object-storage", mw.Admin)
	{
		objectStorage.GET("", objectStorageApi.GetEndpoint)
		objectStorage.PUT("", objectStorageApi.UpdateEndpoint)
		objectStorage.POST("/test", objectStorageApi.TestEndpoint)
		objectStorage.POST("/migrate", objectStorageApi.MigrateEndpoint)
		objectStorage.GET("/status", objectStorageApi.StatusEndpoint)
	}

	e.GET("/menus", RoleApi.TreeMenus, mw.Admin)

	// 站内通知与通知渠道
	auditForwardApi := new(api.AuditForwardApi)
	e.POST("/audit-forward/test", auditForwardApi.TestEndpoint, mw.Admin)
	e.GET("/audit-forward/status", auditForwardApi.StatusEndpoint, mw.Admin)

	notificationApi := new(api.NotificationApi)
	notifications := e.Group("/account/notifications")
	{
		notifications.GET("/paging", notificationApi.PagingEndpoint)
		notifications.GET("/unread", notificationApi.UnreadEndpoint)
		notifications.POST("/read", notificationApi.ReadEndpoint)
	}
	e.POST("/notifications/test", notificationApi.TestEndpoint, mw.Admin)
	// 数据库访问：网页 SQL 客户端、原生客户端令牌、SQL 审计
	dbproxy.Routes(e)

	return e
}
