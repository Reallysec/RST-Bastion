// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"

	"next-terminal/server/common/orgctx"
	"next-terminal/server/config"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

var CredentialService = new(credentialService)

type credentialService struct {
}

func (s credentialService) EncryptAll() error {
	items, err := repository.CredentialRepository.FindAll(orgctx.Background())
	if err != nil {
		return err
	}
	for i := range items {
		item := items[i]
		if item.Encrypted {
			continue
		}
		if err := s.Encrypt(&item, config.GlobalCfg.EncryptionPassword); err != nil {
			return err
		}
		if err := repository.CredentialRepository.UpdateById(orgctx.Background(), &item, item.ID); err != nil {
			return err
		}
	}
	return nil
}

func (s credentialService) Encrypt(item *model.Credential, password []byte) error {
	if item.Password != "-" {
		encrypted, err := utils.EncryptString(item.Password, password)
		if err != nil {
			return err
		}
		item.Password = encrypted
	}
	if item.PrivateKey != "-" {
		encrypted, err := utils.EncryptString(item.PrivateKey, password)
		if err != nil {
			return err
		}
		item.PrivateKey = encrypted
	}
	if item.Passphrase != "-" {
		encrypted, err := utils.EncryptString(item.Passphrase, password)
		if err != nil {
			return err
		}
		item.Passphrase = encrypted
	}
	item.Encrypted = true
	return nil
}

func (s credentialService) Decrypt(item *model.Credential, password []byte) error {
	if item.Encrypted {
		if item.Password != "" && item.Password != "-" {
			decrypted, err := utils.DecryptString(item.Password, password)
			if err != nil {
				return err
			}
			item.Password = decrypted
		}
		if item.PrivateKey != "" && item.PrivateKey != "-" {
			decrypted, err := utils.DecryptString(item.PrivateKey, password)
			if err != nil {
				return err
			}
			item.PrivateKey = decrypted
		}
		if item.Passphrase != "" && item.Passphrase != "-" {
			decrypted, err := utils.DecryptString(item.Passphrase, password)
			if err != nil {
				return err
			}
			item.Passphrase = decrypted
		}
	}
	return nil
}

func (s credentialService) FindByIdAndDecrypt(ctx context.Context, id string) (o model.Credential, err error) {
	credential, err := repository.CredentialRepository.FindById(ctx, id)
	if err != nil {
		return o, err
	}
	if err := s.Decrypt(&credential, config.GlobalCfg.EncryptionPassword); err != nil {
		return o, err
	}
	return credential, nil
}

func (s credentialService) Create(ctx context.Context, item *model.Credential) error {
	// 加密密码之后进行存储
	if err := s.Encrypt(item, config.GlobalCfg.EncryptionPassword); err != nil {
		return err
	}
	return repository.CredentialRepository.Create(ctx, item)
}
