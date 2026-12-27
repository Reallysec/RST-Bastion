// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package app

import (
	"context"
	"encoding/json"
	"fmt"

	"next-terminal/server/api"
	"next-terminal/server/branding"
	"next-terminal/server/config"
	"next-terminal/server/dbproxy"
	"next-terminal/server/edition"
	"next-terminal/server/license"
	"next-terminal/server/service"
	"next-terminal/server/sshd"
	"next-terminal/server/task"

	"github.com/labstack/echo/v4"
)

var app *App

type App struct {
	Server *echo.Echo
}

func newApp() *App {
	return &App{}
}

func init() {
	setupCache()
	app = newApp()
}

func (app App) InitDBData() (err error) {
	if err := service.PropertyService.DeleteDeprecatedProperty(); err != nil {
		return err
	}
	if err := service.PropertyService.InitProperties(); err != nil {
		return err
	}
	if err := service.UserService.InitUser(); err != nil {
		return err
	}
	// 多组织迁移（幂等）：默认组织、旧数据归入默认组织、用户加入默认组织（docs/MULTI_ORG.md 第 7 节）。
	// 必须在任何按组织隔离的读写（计划任务等）之前执行
	if err := service.OrgService.Migrate(); err != nil {
		return err
	}
	// 在会产生审计记录的步骤之前启动，上次遗留的在线会话改为断开时也能外发
	service.AuditForwardService.Start()
	if err := service.JobService.InitJob(); err != nil {
		return err
	}
	if err := service.UserService.FixUserOnlineState(); err != nil {
		return err
	}
	if err := service.SessionService.FixSessionState(); err != nil {
		return err
	}
	if err := edition.Start(); err != nil {
		return err
	}
	// 必须在任何凭证加解密之前确定加密密钥
	if err := service.ResolveEncryptionKey(); err != nil {
		return err
	}
	if err := service.SessionService.EmptyPassword(); err != nil {
		return err
	}
	if err := service.CredentialService.EncryptAll(); err != nil {
		return err
	}
	if err := service.AssetService.EncryptAll(); err != nil {
		return err
	}
	if err := service.MigrateLegacySecrets(); err != nil {
		return err
	}
	// 网关密钥已加密，需在密钥确定与迁移之后再连接网关
	if err := service.GatewayService.LoadAll(); err != nil {
		return err
	}
	service.OperationLogService.Start()
	if err := service.PasswordPolicyService.InitPasswordChangedAt(); err != nil {
		return err
	}
	if err := service.StorageService.InitStorages(); err != nil {
		return err
	}
	if err := license.Init(); err != nil {
		return err
	}
	if err := service.MenuService.Init(); err != nil {
		return err
	}
	if err := service.RoleService.Init(); err != nil {
		return err
	}
	// 修复数据
	if err := service.AssetService.FixSshMode(); err != nil {
		return err
	}
	if err := service.SessionService.FixSshMode(); err != nil {
		return err
	}

	if err := service.MigrateService.Migrate(); err != nil {
		return err
	}

	return nil
}

func (app App) ReloadData() error {
	if err := service.SecurityService.ReloadAccessSecurity(); err != nil {
		return err
	}
	if err := service.UserService.ReloadToken(); err != nil {
		return err
	}
	if err := service.AccessTokenService.Reload(); err != nil {
		return err
	}
	return nil
}

func Run() error {

	fmt.Print(branding.Hi)

	if err := app.InitDBData(); err != nil {
		panic(err)
	}
	if err := app.ReloadData(); err != nil {
		panic(err)
	}
	app.Server = setupRoutes()

	if config.GlobalCfg.Debug {
		jsonBytes, err := json.MarshalIndent(config.GlobalCfg, "", "    ")
		if err != nil {
			return err
		}
		fmt.Printf("当前配置为: %v\n", string(jsonBytes))
	}

	_cli := service.NewCli()

	if config.GlobalCfg.ResetPassword != "" {
		return _cli.ResetPassword(config.GlobalCfg.ResetPassword)
	}
	if config.GlobalCfg.ResetTotp != "" {
		return _cli.ResetTotp(config.GlobalCfg.ResetTotp)
	}

	if config.GlobalCfg.NewEncryptionKey != "" {
		if err := _cli.ChangeEncryptionKey(config.GlobalCfg.EncryptionKey, config.GlobalCfg.NewEncryptionKey); err != nil {
			return err
		}
		// 密钥来自密钥文件或历史默认值时，把新密钥写回密钥文件；显式配置的 encryption-key 需要用户自行更新配置
		if service.EncryptionKeySource != service.KeySourceConfig {
			if err := service.WriteEncryptionKeyFile(config.GlobalCfg.NewEncryptionKey); err != nil {
				return err
			}
			fmt.Printf("新密钥已写入 %s\n", config.GlobalCfg.EncryptionKeyFile)
		} else {
			fmt.Println("密钥已轮换，请把配置中的 encryption-key 改为新口令后再启动")
		}
		return nil
	}

	api.InitUpgrade(context.Background())

	ticker := task.NewTicker()
	ticker.SetupTicker()
	// 录像上传到对象存储（未启用时只做空轮询）
	service.RecordingStorageService.Start()

	if config.GlobalCfg.Sshd.Enable {
		go sshd.Sshd.Serve()
	}
	// 数据库代理（原生客户端），未配置监听地址时不启动
	dbproxy.Serve()

	if config.GlobalCfg.Server.Cert != "" && config.GlobalCfg.Server.Key != "" {
		return app.Server.StartTLS(config.GlobalCfg.Server.Addr, config.GlobalCfg.Server.Cert, config.GlobalCfg.Server.Key)
	} else {
		return app.Server.Start(config.GlobalCfg.Server.Addr)
	}
}
