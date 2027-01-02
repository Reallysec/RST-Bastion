// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"errors"
	"fmt"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"os"
	"path/filepath"
	"strings"
	"time"

	"next-terminal/server/branding"
	"next-terminal/server/common"
	"next-terminal/server/config"
	"next-terminal/server/env"
	"next-terminal/server/global/cache"
	"next-terminal/server/i18n"
	"next-terminal/server/license"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"

	"context"

	"gorm.io/gorm"
)

const SuperAdminID = `abcdefghijklmnopqrstuvwxyz`

var UserService = new(userService)

type userService struct {
	baseService
}

// PropAdminRolesInited 没有角色的旧管理员已补上系统管理员角色。只做一次：
// 否则只有新建用户权限的人可以建一个没有角色的管理员，重启后它就成了系统管理员
const PropAdminRolesInited = "admin-roles-inited"

// adminRolesInited 是否已经补过。v1.3.9 起的版本每次启动都会补，并在启动的最后记录数据库结构版本（见 migrate.go）：
// 有这个版本号说明已经补过，现在仍没有角色的管理员是之后新建或被移除了角色的，不能再补。
// 更早的版本、或没有记录版本号的，第一次启动时补一次
func adminRolesInited() (bool, error) {
	for _, name := range []string{PropAdminRolesInited, "version"} {
		p, err := repository.PropertyRepository.FindByName(context.Background(), name)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			continue
		}
		if err != nil {
			return false, err
		}
		if name == "version" && p.Value >= "v1.3.9" || name == PropAdminRolesInited && p.Value == "true" {
			return true, nil
		}
	}
	return false, nil
}

func (service userService) InitUser() (err error) {
	inited, err := adminRolesInited()
	if err != nil {
		return err
	}

	users, err := repository.UserRepository.FindAll(context.TODO())
	if err != nil {
		return err
	}

	if len(users) == 0 {
		// 首次初始化生成随机密码（可通过环境变量 INIT_ADMIN_PASSWORD 指定）。
		// 写入仅属主可读的文件而不是打印：容器日志会长期保留，能读日志的人都能拿到管理员密码
		initPassword := os.Getenv("INIT_ADMIN_PASSWORD")
		if initPassword == "" {
			initPassword = NewToken()[:16]
			file := InitialAdminPasswordFile()
			_ = os.MkdirAll(filepath.Dir(file), 0700)
			if err := os.WriteFile(file, []byte(initPassword+"\n"), 0600); err != nil {
				return fmt.Errorf("写入初始管理员密码文件失败：%w", err)
			}
			fmt.Printf("\n================================================================\n"+
				"  初始管理员账号: admin\n"+
				"  初始管理员密码已写入: %s\n"+
				"  登录后修改密码，该文件会自动删除\n"+
				"================================================================\n\n", file)
		}
		var pass []byte
		if pass, err = utils.Encoder.Encode([]byte(initPassword)); err != nil {
			return err
		}

		user := model.User{
			ID:       SuperAdminID,
			Username: "admin",
			Password: string(pass),
			Nickname: "超级管理员",
			Type:     nt.TypeAdmin,
			Created:  common.NowJsonTime(),
			Status:   nt.StatusEnabled,
			// 随机生成的初始密码登录后必须修改
			MustChangePassword: os.Getenv("INIT_ADMIN_PASSWORD") == "",
			PasswordChangedAt:  time.Now().UnixMilli(),
		}
		if err := repository.UserRepository.Create(context.TODO(), &user); err != nil {
			return err
		}

	} else {
		for i := range users {
			// 修正默认用户类型为管理员
			if users[i].Type == "" {
				user := model.User{
					Type: nt.TypeUser,
					ID:   users[i].ID,
				}
				if err := repository.UserRepository.Update(context.TODO(), &user); err != nil {
					return err
				}
			}

			if users[i].Type == nt.TypeAdmin && (!inited || service.IsSuperAdmin(users[i].ID)) {
				// 只看有没有任何角色分配（系统级与各组织）：组织管理员只有组织内的分配，
				// 按系统级角色判断会在每次启动时把他们升为系统管理员（越过组织隔离）
				refs, err := repository.UserRoleRefRepository.FindByUserId(context.Background(), users[i].ID)
				if err != nil {
					return err
				}
				if len(refs) == 0 {
					users[i].Roles = []string{"system-administrator"}
					if err := service.saveUserRoles(context.Background(), users[i]); err != nil {
						return err
					}
				}
			}
		}
	}
	return PropertyService.Update(map[string]interface{}{PropAdminRolesInited: true})
}

func (service userService) IsSuperAdmin(userId string) bool {
	return SuperAdminID == userId
}

// CanAccessAllAssets 超级管理员，或在 ctx 所在组织的有效角色中含有「资产管理-接入」权限的管理员，可以接入本组织的任意资产；
// 其余用户（包括只被授予了部分管理功能的管理员）接入他人资产时需要资产授权。资产本身由作用域插件限定在当前组织
func (service userService) CanAccessAllAssets(ctx context.Context, user *model.User) bool {
	return service.HasMenu(ctx, user, "asset-access")
}

func (service userService) FixUserOnlineState() error {
	// 修正用户登录状态
	onlineUsers, err := repository.UserRepository.FindOnlineUsers(context.TODO())
	if err != nil {
		return err
	}
	if len(onlineUsers) > 0 {
		for i := range onlineUsers {
			logs, err := repository.LoginLogRepository.FindAliveLoginLogsByUsername(context.TODO(), onlineUsers[i].Username)
			if err != nil {
				return err
			}
			if len(logs) == 0 {
				if err := repository.UserRepository.UpdateOnlineByUsername(context.TODO(), onlineUsers[i].Username, false); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (service userService) Logout(token string) {
	// 移除时 OnEvicted 只作废这个登录签发的原生客户端连接令牌（全部下线、改密等走 RevokeUserTokens 作废全部）
	cache.TokenManager.Delete(token)
}

func (service userService) LogoutByToken(token string) (err error) {
	loginLog, err := repository.LoginLogRepository.FindById(context.TODO(), token)
	if err != nil {
		return err
	}

	loginLogForUpdate := &model.LoginLog{LogoutTime: common.NowJsonTime(), ID: token}
	err = repository.LoginLogRepository.Update(context.TODO(), loginLogForUpdate)
	if err != nil {
		return err
	}

	loginLogs, err := repository.LoginLogRepository.FindAliveLoginLogsByUsername(context.TODO(), loginLog.Username)
	if err != nil {
		return err
	}

	if len(loginLogs) == 0 {
		err = repository.UserRepository.UpdateOnlineByUsername(context.TODO(), loginLog.Username, false)
	}
	return err
}

func (service userService) LogoutById(c context.Context, id string) error {
	service.RevokeUserTokens(id, true)
	return nil
}

// OnEvicted 登录令牌从缓存移除（退出、被踢下线、过期）时调用：记录退出时间，并作废该登录签发的原生客户端连接令牌
func (service userService) OnEvicted(token string, value interface{}) {
	NativeTokenService.RevokeSession(token)
	if strings.HasPrefix(token, "forever") {
	} else {
		err := service.LogoutByToken(TokenID(token))
		if err != nil && !errors.Is(gorm.ErrRecordNotFound, err) {
		}
	}
}

func (service userService) UpdateStatusById(id string, status string) error {
	if nt.StatusEnabled == status {
		// 检查与写入之间持有配额锁，并发启用不会超出授权用户数
		unlock := license.LockQuota()
		defer unlock()
		u, err := repository.UserRepository.FindById(context.TODO(), id)
		if err != nil {
			return err
		}
		if u.Status != nt.StatusEnabled {
			if err := license.CheckUserQuota(context.TODO()); err != nil {
				return err
			}
		}
	}
	if nt.StatusDisabled == status {
		// 将该用户下线，并断开其在线会话
		if err := service.LogoutById(context.TODO(), id); err != nil {
			return err
		}
		SessionService.CloseSessionsByUser(id, "用户已被停用")
	}
	u := model.User{
		ID:     id,
		Status: status,
	}
	return repository.UserRepository.Update(context.TODO(), &u)

}

func (service userService) ReloadToken() error {
	// 令牌只保存在内存中，数据库仅存摘要，重启后需要重新登录
	return service.expireAliveLoginLogs()
}

// CreateUser 创建用户，返回新用户的 ID
// CreateUser 创建用户并加入 ctx 所在组织（全部组织视图或系统作用域下加入默认组织），返回新用户的 ID
func (service userService) CreateUser(ctx context.Context, user model.User) (id string, err error) {
	orgId := orgctx.OrgID(ctx)
	if orgId == "" {
		orgId = orgctx.DefaultOrgID
	}
	// 检查与写入之间持有配额锁（到事务提交为止），并发创建不会超出授权用户数
	unlock := license.LockQuota()
	defer unlock()
	if err := CheckReservedUsername(user.Username); err != nil {
		return "", err
	}
	err = env.GetDB().Transaction(func(tx *gorm.DB) error {
		c := service.TxContext(orgctx.WithOrg(context.Background(), orgId), tx)
		exist, err := repository.UserRepository.ExistByUsername(c, user.Username)
		if err != nil {
			return err
		}
		if exist {
			return fmt.Errorf("username %s is already used", user.Username)
		}
		if err := license.CheckUserQuota(c); err != nil {
			return err
		}
		var pass []byte
		if pass, err = utils.Encoder.Encode([]byte(user.Password)); err != nil {
			return err
		}
		// 管理员接口只能创建本地账号，外部来源由 LDAP / OIDC 登录或同步创建
		user.Source = nt.SourceLocal
		user.ExternalIssuer, user.ExternalID = "", ""
		user.Password = string(pass)
		user.PasswordChangedAt = time.Now().UnixMilli()

		user.ID = utils.UUID()
		user.Created = common.NowJsonTime()
		user.Status = nt.StatusEnabled
		if !MultiOrgEnabled() {
			orgId = orgctx.DefaultOrgID
		}
		user.DefaultOrgId = orgId

		if err := repository.UserRepository.Create(c, &user); err != nil {
			return err
		}
		if err := OrgService.JoinOnCreate(c, user.ID, orgId); err != nil {
			return err
		}
		if err := service.saveUserRoles(c, user); err != nil {
			return err
		}
		if err := StorageService.CreateStorageByUser(c, &user); err != nil {
			return err
		}

		return nil
	})
	// 事务提交、用户确实建好后才发通知。邮件里不写密码（邮件经多台服务器转发并长期留在收件箱），初始密码由管理员另行告知
	if err == nil && user.Mail != "" {
		subject := i18n.Tf("%s 注册通知", branding.Name)
		text := i18n.Tf("您好，%s。\n管理员为你开通了账户，账号：%s\n初始密码请向管理员获取，登录后请立即修改。\n", user.Username, user.Username)
		go MailService.SendMail(user.Mail, subject, text)
	}
	if err != nil {
		return "", err
	}
	return user.ID, nil

}

func (service userService) saveUserRoles(c context.Context, user model.User) error {
	for _, role := range user.Roles {
		ref := &model.UserRoleRef{
			ID:     utils.UUID(),
			UserId: user.ID,
			RoleId: role,
		}
		if err := repository.UserRoleRefRepository.Create(c, ref); err != nil {
			return err
		}
	}
	return nil
}

// DeleteUserById 删除全局用户：所有组织中的成员关系、角色、用户组成员关系与资产授权一并删除。
// 调用方负责确认操作人有权删除（见 OrgService.CanManageUser）
func (service userService) DeleteUserById(userId string) error {
	user, err := repository.UserRepository.FindById(context.Background(), userId)
	if err != nil {
		return err
	}
	err = env.GetDB().Transaction(func(tx *gorm.DB) error {
		c := service.TxContext(orgctx.Background(), tx)
		if err := repository.OrgMemberRepository.DeleteByUserId(c, userId); err != nil {
			return err
		}
		// 删除用户与用户组的关系
		if err := repository.UserGroupMemberRepository.DeleteByUserId(c, userId); err != nil {
			return err
		}
		// 删除用户与资产的关系
		if err := repository.AuthorisedRepository.DeleteByUserId(c, userId); err != nil {
			return err
		}
		// 删除用户的默认磁盘空间
		if err := StorageService.DeleteStorageById(c, userId, true); err != nil {
			return err
		}
		// 删除用户与角色的关系
		if err := repository.UserRoleRefRepository.DeleteByUserId(c, user.ID); err != nil {
			return err
		}
		// 删除用户登记的 SSH 公钥
		if err := repository.UserPublicKeyRepository.DeleteByUserId(c, user.ID); err != nil {
			return err
		}
		// 删除用户登记的通行密钥
		if err := c.Value(nt.DB).(*gorm.DB).Where("user_id = ?", userId).Delete(&model.WebauthnCredential{}).Error; err != nil {
			return err
		}
		// 删除用户的站内通知（工单保留作为审计记录）
		if err := repository.NotificationRepository.DeleteByUserId(c, userId); err != nil {
			return err
		}
		// 删除用户
		if err := repository.UserRepository.DeleteById(c, userId); err != nil {
			return err
		}
		return nil
	})

	if err != nil {
		return err
	}

	// 下线该用户并撤销其 API 访问令牌
	service.RevokeUserTokens(user.ID, true)
	_ = AccessTokenService.DelAccessToken(context.Background(), user.ID)
	SessionService.CloseSessionsByUser(user.ID, "用户已被删除")
	return nil
}

// LogoutLogins 让这些仍在线的登录下线，登录日志保留；已退出的和登录失败的记录不变
func (service userService) LogoutLogins(ids []string) error {
	for _, id := range ids {
		l, err := repository.LoginLogRepository.FindById(context.TODO(), id)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if l.State != "1" || !l.LogoutTime.IsZero() {
			continue
		}
		service.revokeByLoginLogId(id)
		if err := service.LogoutByToken(id); err != nil {
			return err
		}
	}
	return nil
}

func (service userService) DeleteLoginLogs(ids []string) error {
	for _, id := range ids {
		// 移除缓存中的 token（会触发 OnEvicted 记录退出时间）
		service.revokeByLoginLogId(id)
		if err := service.LogoutByToken(id); err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		// 删除登录日志
		if err := repository.LoginLogRepository.DeleteById(context.TODO(), id); err != nil {
			return err
		}
	}
	return nil
}

func (service userService) SaveLoginLog(clientIP, clientUserAgent string, username string, success, remember bool, id, reason string) error {
	loginLog := model.LoginLog{
		Username:        username,
		ClientIP:        clientIP,
		ClientUserAgent: clientUserAgent,
		LoginTime:       common.NowJsonTime(),
		Reason:          reason,
		Remember:        remember,
	}
	if success {
		loginLog.State = "1"
		loginLog.ID = id
	} else {
		loginLog.State = "0"
		loginLog.ID = utils.LongUUID()
	}

	if err := repository.LoginLogRepository.Create(context.TODO(), &loginLog); err != nil {
		return err
	}
	return nil
}

// UpdateUser 修改用户。setRoles 为 false 时不改系统级角色（只有系统级用户能设置，见 docs/MULTI_ORG.md 2.3）
func (service userService) UpdateUser(id string, user model.User, setRoles bool) error {
	unlock := license.LockQuota()
	defer unlock()
	var disabled bool
	err := env.GetDB().Transaction(func(tx *gorm.DB) error {
		ctx := service.TxContext(context.Background(), tx)

		dbUser, err := repository.UserRepository.FindById(ctx, id)
		if err != nil {
			return err
		}

		if dbUser.Username != user.Username {
			if err := CheckReservedUsername(user.Username); err != nil {
				return err
			}
			// 外部账号按登录名与目录或 IdP 对应，改名后会被当成另一个人
			if IsExternalUser(&dbUser) {
				return errors.New("不能修改外部账号的登录名")
			}
			// 修改了登录账号
			exist, err := repository.UserRepository.ExistByUsername(ctx, user.Username)
			if err != nil {
				return err
			}
			if exist {
				return fmt.Errorf("username %s is already used", user.Username)
			}
		}

		// 以路径中的 id 为准；密码、双因素密钥、在线状态等不能经由编辑接口修改
		// （原实现直接 Updates 请求体：请求体带 password 会把明文写入数据库，缺 id 时角色关联也删不掉）
		user.ID = id
		user.Password = ""
		user.TOTPSecret = ""
		user.Online = nil
		user.Source = ""
		user.Created = common.JsonTime{}
		if user.Status != "" && user.Status != nt.StatusEnabled && user.Status != nt.StatusDisabled {
			return fmt.Errorf("invalid status %s", user.Status)
		}
		// 编辑接口也能改状态：重新启用要检查授权用户数，停用要下线并断开会话（原实现只在状态接口里处理）
		if user.Status == nt.StatusEnabled && dbUser.Status != nt.StatusEnabled {
			if err := license.CheckUserQuota(ctx); err != nil {
				return err
			}
		}
		disabled = user.Status == nt.StatusDisabled && dbUser.Status != nt.StatusDisabled

		if setRoles {
			if err := repository.UserRoleRefRepository.DeleteSystemByUserId(ctx, user.ID); err != nil {
				return err
			}
			if err := service.saveUserRoles(ctx, user); err != nil {
				return err
			}
		}
		user.DefaultOrgId = ""

		// 移除用户角色的缓存
		cache.UserRolesManager.Delete(id)

		return repository.UserRepository.Update(ctx, &user)
	})
	if err == nil && disabled {
		service.RevokeUserTokens(id, true)
		SessionService.CloseSessionsByUser(id, "用户已被停用")
	}
	return err
}

func (service userService) FindById(id string) (*model.User, error) {
	item, err := repository.UserRepository.FindById(context.TODO(), id)
	if err != nil {
		return nil, err
	}

	roles, err := RoleService.GetRolesByUserId(id)
	if err != nil {
		return nil, err
	}
	item.Roles = roles

	return &item, nil
}

func (service userService) ResetTotp(ids []string) error {
	err := service.Transaction(context.Background(), func(ctx context.Context) error {
		for _, id := range ids {
			u := &model.User{
				TOTPSecret: "-",
				ID:         id,
			}
			if err := repository.UserRepository.Update(ctx, u); err != nil {
				return err
			}
			// 重置多因素认证同时删除通行密钥（用户丢失设备时由管理员重置）
			if err := ctx.Value(nt.DB).(*gorm.DB).Where("user_id = ?", id).Delete(&model.WebauthnCredential{}).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// 管理员重置双因素通常意味着账号可能失控：令牌一并作废
	for _, id := range ids {
		service.RevokeAllCredentials(id)
	}
	return nil
}

func (service userService) ChangePassword(ids []string, password string) error {
	// 管理员重置的密码：开启强制改密时，用户下次登录必须先改成自己的密码
	mustChange := PasswordPolicyService.Load().ForceChange
	err := service.Transaction(context.Background(), func(ctx context.Context) error {
		for _, id := range ids {
			user, err := repository.UserRepository.FindById(ctx, id)
			if err != nil {
				return err
			}
			if IsExternalUser(&user) {
				return fmt.Errorf("%s 是外部账号，密码由 LDAP 或身份提供方管理", user.Username)
			}
			if err := PasswordPolicyService.SetPassword(ctx, &user, password, mustChange); err != nil {
				return err
			}

			if user.Mail != "" {
				subject := i18n.T("密码修改通知")
				text := i18n.Tf("您好，%s。\n管理员已重置您的登录密码，请向管理员获取新密码并在登录后立即修改。\n", user.Username)
				go MailService.SendMail(user.Mail, subject, text)
			}
		}

		return nil
	})
	if err != nil {
		return err
	}
	// 密码被重置后强制该用户重新登录，API 令牌一并作废
	for _, id := range ids {
		service.RevokeAllCredentials(id)
	}
	return nil
}

// InitialAdminPasswordFile 首次安装生成的管理员密码所在文件（与加密密钥文件同目录，即数据目录）
func InitialAdminPasswordFile() string {
	return filepath.Join(filepath.Dir(config.GlobalCfg.EncryptionKeyFile), "initial-admin-password")
}

// HasMenu 用户在 ctx 所在组织内是否拥有某个菜单权限（超级管理员拥有全部菜单，普通用户没有角色菜单）
func (service userService) HasMenu(ctx context.Context, user *model.User, menu string) bool {
	if service.IsSuperAdmin(user.ID) {
		return true
	}
	if user.Type != nt.TypeAdmin {
		return false
	}
	return RoleService.EffectiveMenus(ctx, user.ID)[menu]
}
