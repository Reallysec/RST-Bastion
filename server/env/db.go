// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package env

import (
	"fmt"

	"next-terminal/server/common/orgctx"
	"next-terminal/server/config"
	"next-terminal/server/model"

	"github.com/glebarez/sqlite"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func setupDB() *gorm.DB {

	var logMode logger.Interface
	if config.GlobalCfg.Debug {
		logMode = logger.Default.LogMode(logger.Info)
	} else {
		logMode = logger.Default.LogMode(logger.Silent)
	}

	fmt.Printf("当前数据库模式为：%v\n", config.GlobalCfg.DB)
	var err error
	var db *gorm.DB
	if config.GlobalCfg.DB == "mysql" {
		dsn := fmt.Sprintf("%s:%s@tcp(%s:%d)/%s?charset=utf8mb4&parseTime=True&loc=Local&timeout=60s",
			config.GlobalCfg.Mysql.Username,
			config.GlobalCfg.Mysql.Password,
			config.GlobalCfg.Mysql.Hostname,
			config.GlobalCfg.Mysql.Port,
			config.GlobalCfg.Mysql.Database,
		)
		db, err = gorm.Open(mysql.Open(dsn), &gorm.Config{
			Logger: logMode,
		})
	} else {
		dsn := fmt.Sprintf("file:%s?cache=shared&mode=rwc", config.GlobalCfg.Sqlite.File)
		db, err = gorm.Open(sqlite.Open(dsn), &gorm.Config{
			Logger:                 logMode,
			SkipDefaultTransaction: true,
		})
	}

	if err != nil {
		panic(fmt.Errorf("连接数据库异常: %v", err.Error()))
	}

	// 多组织：按组织隔离的表由插件强制加 org_id 条件（docs/MULTI_ORG.md）
	orgctx.RegisterTables(model.OrgScopedTables...)
	if err := orgctx.Register(db); err != nil {
		panic(fmt.Errorf("注册组织作用域插件异常: %v", err.Error()))
	}
	// 建表在系统作用域中进行：迁移器读取列信息时会查询隔离表
	mdb := db.WithContext(orgctx.Background())
	if err := mdb.AutoMigrate(&model.User{}, &model.Asset{}, &model.AssetAttribute{}, &model.Session{}, &model.Command{},
		&model.Credential{}, &model.Property{}, &model.UserGroup{}, &model.UserGroupMember{},
		&model.LoginLog{}, &model.Job{}, &model.JobLog{}, &model.AccessSecurity{}, &model.AccessGateway{},
		&model.Storage{}, &model.Strategy{},
		&model.AccessToken{}, &model.ShareSession{},
		&model.Role{}, &model.RoleMenuRef{}, &model.UserRoleRef{},
		&model.LoginPolicy{}, &model.LoginPolicyUserRef{}, &model.TimePeriod{},
		&model.StorageLog{}, &model.OperationLog{}, &model.PasswordHistory{}, &model.AssetAccount{}, &model.AssetNode{}, &model.AssetNodeRef{}, &model.Authorised{}, &model.SessionCommand{}, &model.LicenseState{}, &model.UpgradeLog{},
		&model.CommandFilter{}, &model.CommandFilterRule{}, &model.KnownHost{},
		// 通行密钥（多因素认证）
		&model.WebauthnCredential{}); err != nil {
		panic(fmt.Errorf("初始化数据库表结构异常: %v", err.Error()))
	}
	// 用户 SSH 公钥、改密日志
	if err := mdb.AutoMigrate(&model.UserPublicKey{}, &model.PasswordChangeLog{}); err != nil {
		panic(fmt.Errorf("初始化数据库表结构异常: %v", err.Error()))
	}
	// 账号自动化（账号模板、执行记录、发现的账号）
	if err := mdb.AutoMigrate(&model.AccountTemplate{}, &model.AccountTemplateTarget{}, &model.AccountChangeRecord{}, &model.DiscoveredAccount{}); err != nil {
		panic(fmt.Errorf("初始化数据库表结构异常: %v", err.Error()))
	}
	// 工单审批、命令复核与通知
	if err := mdb.AutoMigrate(&model.Ticket{}, &model.TicketApprover{}, &model.ApprovalRule{}, &model.Notification{}); err != nil {
		panic(fmt.Errorf("初始化数据库表结构异常: %v", err.Error()))
	}
	// 数据库访问
	if err := mdb.AutoMigrate(&model.DbStatement{}); err != nil {
		panic(fmt.Errorf("初始化数据库表结构异常: %v", err.Error()))
	}
	// 文件分发与剧本（待分发文件、剧本、执行记录与结果）
	if err := mdb.AutoMigrate(&model.OpsFile{}, &model.Playbook{}, &model.OpsRun{}, &model.OpsRunResult{}); err != nil {
		panic(fmt.Errorf("初始化数据库表结构异常: %v", err.Error()))
	}
	// 会话共享协作、录像对象存储
	if err := mdb.AutoMigrate(&model.SessionShare{}, &model.SessionShareEvent{}, &model.ObjectStorageConfig{}, &model.RecordingObject{}); err != nil {
		panic(fmt.Errorf("初始化数据库表结构异常: %v", err.Error()))
	}
	// 等待外发的审计日志
	if err := mdb.AutoMigrate(&model.AuditOutbox{}); err != nil {
		panic(fmt.Errorf("初始化数据库表结构异常: %v", err.Error()))
	}
	// 合规报表
	if err := mdb.AutoMigrate(&model.AuditReport{}); err != nil {
		panic(fmt.Errorf("初始化数据库表结构异常: %v", err.Error()))
	}
	// 多组织：组织、组织成员
	if err := mdb.AutoMigrate(&model.Organization{}, &model.OrgMember{}); err != nil {
		panic(fmt.Errorf("初始化数据库表结构异常: %v", err.Error()))
	}
	return db
}
