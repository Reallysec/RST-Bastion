// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/env"
	"next-terminal/server/license"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"

	"golang.org/x/text/unicode/norm"
	"gorm.io/gorm"
)

// LDAP 与 OIDC 登录共用的账号映射规则。外部身份（issuer + 唯一标识）是绑定依据，用户名只用于首次匹配：
//  1. 按 (来源, issuer, 唯一标识) 找到账号：就是这个人。目录或 IdP 里改了登录名时，本地用户名跟着改；
//     新名字与其他账号重名时不改名，仍按外部身份放行（见 renameExternalUser）；
//  2. 按用户名（NFKC 规范化、忽略大小写）找到账号：
//     - 来源不同（本地账号、另一种外部来源）：拒绝，目录或 IdP 里的同名用户不能接管本地管理员；
//     - 来源相同但已绑定了另一个外部身份：拒绝（离职后同名的新员工不能继承旧账号）；
//     - 来源相同且尚未绑定：补写外部身份后使用；
//  3. 都没有：开启了自动创建时创建为普通用户（无角色、无资产授权），否则拒绝。

var (
	// ErrExternalConflict 登录名与其他来源的账号重名
	ErrExternalConflict = errors.New("与已有的其他来源账号重名，已拒绝登录")
	// ErrExternalIdentity 同名账号已绑定另一个外部身份
	ErrExternalIdentity = errors.New("同名账号已绑定另一个外部身份，已拒绝登录")
	// ErrExternalNoAccount 未开启自动创建且账号不存在
	ErrExternalNoAccount = errors.New("账号不存在且未开启自动创建")
)

func isNotFound(err error) bool { return errors.Is(err, gorm.ErrRecordNotFound) }

// IsExternalUser 账号由 LDAP 或 OIDC 认证，没有可用的本地密码
func IsExternalUser(u *model.User) bool {
	return u.Source != "" && u.Source != nt.SourceLocal
}

// ExternalIdentity 外部来源返回的用户
type ExternalIdentity struct {
	Source   string
	Issuer   string
	ID       string // 外部唯一标识：OIDC sub，LDAP objectGUID / entryUUID
	Username string
	Nickname string
	Mail     string
}

// normalizeExternalUsername NFKC 规范化（全角“ａｄｍｉｎ”与“admin”视为同一个名字），拒绝控制字符和格式字符（零宽字符等）
func normalizeExternalUsername(s string) (string, error) {
	s = strings.TrimSpace(norm.NFKC.String(s))
	if s == "" || len(s) > 200 {
		return "", errors.New("外部账号的登录名为空或过长")
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", errors.New("外部账号的登录名包含不可见字符")
		}
	}
	return s, nil
}

// usernameKey 比较用户名时用的键：NFKC + 大小写折叠
func usernameKey(s string) string {
	return strings.ToLower(norm.NFKC.String(strings.TrimSpace(s)))
}

// findByUsernameFold 按规范化后的用户名查找；同名（只差大小写）的多个账号里优先返回完全相同的那个
func findByUsernameFold(c context.Context, username string) (model.User, error) {
	users, err := repository.UserRepository.FindByUsernameFold(c, username)
	if err != nil {
		return model.User{}, err
	}
	key := usernameKey(username)
	var found *model.User
	for i := range users {
		if usernameKey(users[i].Username) != key {
			continue
		}
		if users[i].Username == username {
			return users[i], nil
		}
		if found == nil {
			found = &users[i]
		}
	}
	if found == nil {
		// SQLite 的 lower() 只处理 ASCII，再按原样精确查一次
		return repository.UserRepository.FindByUsername(c, username)
	}
	return *found, nil
}

// matchExternalUser 按上面的规则 1、2 查找，找不到返回 gorm.ErrRecordNotFound
func matchExternalUser(c context.Context, id ExternalIdentity) (ExternalLogin, error) {
	if id.ID != "" {
		u, err := repository.UserRepository.FindByExternal(c, id.Source, id.Issuer, id.ID)
		if err == nil {
			r := ExternalLogin{User: u}
			if usernameKey(u.Username) != usernameKey(id.Username) {
				if r.Renamed, r.Note, err = renameExternalUser(c, &r.User, id.Username); err != nil {
					return ExternalLogin{}, err
				}
			}
			return r, nil
		}
		if !isNotFound(err) {
			return ExternalLogin{}, err
		}
	}
	u, err := findByUsernameFold(c, id.Username)
	switch {
	case err != nil:
		return ExternalLogin{}, err
	case u.Source != id.Source:
		return ExternalLogin{}, ErrExternalConflict
	case u.ExternalID == "" && u.ExternalIssuer == "":
		if id.ID != "" {
			if err := repository.UserRepository.UpdateExternal(c, u.ID, id.Issuer, id.ID); err != nil {
				return ExternalLogin{}, err
			}
			u.ExternalIssuer, u.ExternalID = id.Issuer, id.ID
		}
		return ExternalLogin{User: u}, nil
	case u.ExternalIssuer != id.Issuer || u.ExternalID != id.ID:
		return ExternalLogin{}, ErrExternalIdentity
	default:
		return ExternalLogin{User: u}, nil
	}
}

// ResolveExternalUser 找到或（jit 时）创建外部来源的账号
func ResolveExternalUser(id ExternalIdentity, jit bool) (ExternalLogin, error) {
	username, err := normalizeExternalUsername(id.Username)
	if err != nil {
		return ExternalLogin{}, err
	}
	id.Username = username
	if id.ID == "" {
		return ExternalLogin{}, errors.New("外部账号缺少唯一标识")
	}
	ctx := context.TODO()
	u, err := matchExternalUser(ctx, id)
	if err == nil || !isNotFound(err) {
		return u, err
	}
	if !jit {
		return ExternalLogin{}, ErrExternalNoAccount
	}
	created, err := createExternalUser(id)
	if err != nil {
		// 同一个人并发首次登录：另一个请求已经建好了账号，按同样的规则再查一次
		if again, err2 := matchExternalUser(ctx, id); err2 == nil {
			return again, nil
		}
		return ExternalLogin{}, err
	}
	return ExternalLogin{User: created}, nil
}

// createExternalUser 创建外部来源的普通用户。本地密码设为随机值的哈希，任何人都无法用它登录；
// 不发开户邮件（密码不由本系统管理）。
func createExternalUser(id ExternalIdentity) (model.User, error) {
	nickname := id.Nickname
	if nickname == "" {
		nickname = id.Username
	}
	unlock := license.LockQuota()
	defer unlock()
	var user model.User
	jitOrg := OrgService.JitOrg()
	err := env.GetDB().Transaction(func(tx *gorm.DB) error {
		c := context.WithValue(orgctx.Background(), nt.DB, tx)
		if err := CheckReservedUsername(id.Username); err != nil {
			return err
		}
		if _, err := findByUsernameFold(c, id.Username); err == nil {
			return fmt.Errorf("username %s is already used", id.Username)
		} else if !isNotFound(err) {
			return err
		}
		if err := license.CheckUserQuota(c); err != nil {
			return err
		}
		pass, err := utils.Encoder.Encode([]byte(NewToken()))
		if err != nil {
			return err
		}
		user = model.User{
			ID:                utils.UUID(),
			Username:          id.Username,
			Password:          string(pass),
			Nickname:          nickname,
			Mail:              id.Mail,
			Type:              nt.TypeUser,
			Source:            id.Source,
			ExternalIssuer:    id.Issuer,
			ExternalID:        id.ID,
			Status:            nt.StatusEnabled,
			Created:           common.NowJsonTime(),
			PasswordChangedAt: time.Now().UnixMilli(),
			DefaultOrgId:      jitOrg,
		}
		if err := repository.UserRepository.Create(c, &user); err != nil {
			return err
		}
		// 自动建号加入「外部认证默认组织」（docs/MULTI_ORG.md）
		if err := OrgService.JoinOnCreate(c, user.ID, jitOrg); err != nil {
			return err
		}
		return StorageService.CreateStorageByUser(c, &user)
	})
	return user, err
}

// VerifyPassword 校验账号的登录密码：本地账号比对哈希，LDAP 账号向目录绑定验证；
// OIDC 账号没有密码。用于开启双因素、生成 API 令牌、内置 SSH 登录等需要再次验证密码的场合。
func VerifyPassword(u *model.User, password string) error {
	switch {
	case !IsExternalUser(u):
		return utils.Encoder.Match([]byte(u.Password), []byte(password))
	case u.Source == nt.SourceLdap:
		if !LdapService.Enabled() {
			return errors.New("LDAP 登录未开启")
		}
		// 已绑定外部身份：按唯一标识定位目录条目（本地用户名可能因重名没有跟随目录改名）
		if u.ExternalID != "" {
			if u.ExternalIssuer != ldapIssuer {
				return ErrExternalIdentity
			}
			_, err := LdapService.AuthenticateByID(u.ExternalID, password)
			return err
		}
		// 尚未记录外部身份的旧账号：按用户名
		entry, err := LdapService.Authenticate(u.Username, password)
		if err != nil {
			return err
		}
		if usernameKey(entry.Username) != usernameKey(u.Username) {
			return ErrExternalAuth
		}
		return nil
	case u.Source == nt.SourceRadius:
		return RadiusService.VerifyUserPassword(context.TODO(), u, password)
	default:
		return errors.New("该账号通过单点登录认证，没有登录密码")
	}
}

// ExternalLogin 外部身份对应的账号；Renamed、Note 说明本次是否跟随目录或 IdP 改了本地用户名（写入登录日志或同步结果）
type ExternalLogin struct {
	model.User
	Renamed bool
	Note    string
}

// renameExternalUser 目录或 IdP 里改了登录名：把本地用户名改成新名字（调用方已校验并规范化 newName）。
// 新名字与其他任何账号（含本地账号，NFKC + 大小写比较）重名时不改名，返回原因；账号仍按外部身份放行：
// 绑定依据是不可变的唯一标识，不存在接管问题，而拒绝登录会让本人因无法自行解决的重名被锁在门外。
//
// 改名的影响：权限、资产授权、会话、存储空间、令牌都按用户 ID 关联（每次请求按 ID 重新读取用户），不受影响；
// 已结束的登录日志和操作日志保留当时的用户名作为审计记录；尚未退出的登录日志改为新名字，
// 否则这些登录退出时按旧名字更新在线状态会落空，用户一直显示在线。
func renameExternalUser(c context.Context, u *model.User, newName string) (bool, string, error) {
	other, err := findByUsernameFold(c, newName)
	switch {
	case err == nil && other.ID != u.ID:
		log.Warn("外部账号改名与已有账号重名，未改名", log.String("id", u.ID), log.String("from", u.Username), log.String("to", newName))
		return false, fmt.Sprintf("外部账号已改名为 %s，但与已有账号重名，本地仍使用 %s", newName, u.Username), nil
	case err != nil && !isNotFound(err):
		return false, "", err
	}
	old := u.Username
	err = env.GetDB().Transaction(func(tx *gorm.DB) error {
		tc := context.WithValue(c, nt.DB, tx)
		if err := repository.UserRepository.UpdateUsername(tc, u.ID, newName); err != nil {
			return err
		}
		return repository.LoginLogRepository.RenameAlive(tc, old, newName)
	})
	if err != nil {
		return false, "", err
	}
	log.Info("外部账号跟随改名", log.String("id", u.ID), log.String("from", old), log.String("to", newName))
	u.Username = newName
	return true, fmt.Sprintf("外部账号已改名：%s → %s", old, newName), nil
}
