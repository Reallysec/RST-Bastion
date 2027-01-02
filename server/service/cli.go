// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"crypto/md5"
	"errors"
	"fmt"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"strings"

	"next-terminal/server/env"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"

	"gorm.io/gorm"
)

type Cli struct {
}

func NewCli() *Cli {
	return &Cli{}
}

func (cli Cli) ResetPassword(username string) error {
	user, err := repository.UserRepository.FindByUsername(context.TODO(), username)
	if err != nil {
		return err
	}
	password := "next-terminal"
	passwd, err := utils.Encoder.Encode([]byte(password))
	if err != nil {
		return err
	}
	// 重置后的密码是公开的固定值：登录后必须先改密（原实现不要求，可一直使用）
	u := &model.User{
		Password:           string(passwd),
		ID:                 user.ID,
		MustChangePassword: true,
	}
	err = repository.UserRepository.Update(context.TODO(), u)
	PasswordChangeLogService.Record(context.TODO(), PasswordChange{
		Category: model.PasswordLogCategoryUser, Action: model.PasswordLogCliReset, TargetId: user.ID, TargetName: user.Username,
		Fields: []string{"password"}, Err: err,
	})
	return err
}

func (cli Cli) ResetTotp(username string) error {
	user, err := repository.UserRepository.FindByUsername(context.TODO(), username)
	if err != nil {
		return err
	}
	u := &model.User{
		TOTPSecret: "-",
		ID:         user.ID,
	}
	if err := repository.UserRepository.Update(context.TODO(), u); err != nil {
		return err
	}
	return nil
}

func (cli Cli) ChangeEncryptionKey(oldEncryptionKey, newEncryptionKey string) error {

	oldPassword := []byte(fmt.Sprintf("%x", md5.Sum([]byte(oldEncryptionKey))))
	newPassword := []byte(fmt.Sprintf("%x", md5.Sum([]byte(newEncryptionKey))))

	return env.GetDB().Transaction(func(tx *gorm.DB) error {
		c := context.WithValue(orgctx.Background(), nt.DB, tx) // 更换密钥对全部组织执行
		credentials, err := repository.CredentialRepository.FindAll(c)
		if err != nil {
			return err
		}
		for i := range credentials {
			credential := credentials[i]
			if err := CredentialService.Decrypt(&credential, oldPassword); err != nil {
				return err
			}
			if err := CredentialService.Encrypt(&credential, newPassword); err != nil {
				return err
			}
			if err := repository.CredentialRepository.UpdateById(c, &credential, credential.ID); err != nil {
				return err
			}
		}
		assets, err := repository.AssetRepository.FindAll(c)
		if err != nil {
			return err
		}
		for i := range assets {
			asset := assets[i]
			if err := AssetService.Decrypt(&asset, oldPassword); err != nil {
				return err
			}
			if err := AssetService.Encrypt(&asset, newPassword); err != nil {
				return err
			}
			if err := repository.AssetRepository.UpdateById(c, &asset, asset.ID); err != nil {
				return err
			}
		}
		gateways, err := repository.GatewayRepository.FindAll(c)
		if err != nil {
			return err
		}
		for i := range gateways {
			g := gateways[i]
			if err := GatewayService.Decrypt(&g, oldPassword); err != nil {
				return err
			}
			if err := GatewayService.Encrypt(&g, newPassword); err != nil {
				return err
			}
			if err := repository.GatewayRepository.UpdateById(c, &g, g.ID); err != nil {
				return err
			}
		}
		accounts, err := repository.AssetAccountRepository.FindAll(c)
		if err != nil {
			return err
		}
		for i := range accounts {
			a := accounts[i]
			if err := AssetAccountService.Decrypt(&a, oldPassword); err != nil {
				return err
			}
			if err := AssetAccountService.Encrypt(&a, newPassword); err != nil {
				return err
			}
			if err := repository.AssetAccountRepository.Update(c, &a); err != nil {
				return err
			}
		}
		// 资产属性中的密钥（SOCKS 代理密码、Kubernetes 客户端私钥）
		attrs, err := repository.AssetRepository.FindSecretAttributes(c)
		if err != nil {
			return err
		}
		for _, a := range attrs {
			if !strings.HasPrefix(a.Value, "v2:") {
				continue
			}
			plain, err := utils.DecryptString(a.Value, oldPassword)
			if err != nil {
				return err
			}
			value, err := utils.EncryptString(plain, newPassword)
			if err != nil {
				return err
			}
			if err := repository.AssetRepository.UpdateAttributeValue(c, a.AssetId, a.Name, value); err != nil {
				return err
			}
		}
		// 账号模板的固定密钥
		templates, err := repository.AccountTemplateRepository.FindAll(c)
		if err != nil {
			return err
		}
		for i := range templates {
			t := templates[i]
			if err := AccountTemplateService.Decrypt(&t, oldPassword); err != nil {
				return err
			}
			if err := AccountTemplateService.Encrypt(&t, newPassword); err != nil {
				return err
			}
			if err := repository.AccountTemplateRepository.Update(c, &t); err != nil {
				return err
			}
		}
		// 在线授权的心跳密钥
		st, err := repository.LicenseStateRepository.Get(c)
		if err == nil && st.SessionSecret != "" {
			plain, err := utils.DecryptString(st.SessionSecret, oldPassword)
			if err != nil {
				return err
			}
			if st.SessionSecret, err = utils.EncryptString(plain, newPassword); err != nil {
				return err
			}
			if err := repository.LicenseStateRepository.Save(c, &st); err != nil {
				return err
			}
		} else if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		// 录像对象存储的访问密钥
		if err := RecordingStorageService.ChangeKey(c, oldPassword, newPassword); err != nil {
			return err
		}
		// 系统设置里加密存储的 LDAP 绑定密码、OIDC 客户端密钥
		for _, name := range EncryptedPropertyNames() {
			p, err := repository.PropertyRepository.FindByName(c, name)
			if errors.Is(err, gorm.ErrRecordNotFound) || (err == nil && !isSecret(p.Value)) {
				continue
			} else if err != nil {
				return err
			}
			plain, err := utils.DecryptString(p.Value, oldPassword)
			if err != nil {
				return err
			}
			if p.Value, err = utils.EncryptString(plain, newPassword); err != nil {
				return err
			}
			if err := repository.PropertyRepository.UpdateByName(c, &p, name); err != nil {
				return err
			}
		}
		return nil
	})
}
