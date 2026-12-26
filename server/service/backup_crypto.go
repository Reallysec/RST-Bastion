// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"

	"next-terminal/server/dto"

	"golang.org/x/crypto/scrypt"
)

// 备份文件包含全部资产与凭证的明文密钥，导出时必须用操作者输入的口令加密。
// 格式：scrypt(口令, salt) 派生 AES-256 密钥，AES-GCM 加密备份 JSON。

const BackupFormat = "bastion-backup-v1"

// MinBackupPassphrase 备份口令最短长度
const MinBackupPassphrase = 8

type EncryptedBackup struct {
	Format string `json:"format"`
	KDF    string `json:"kdf"`
	Salt   []byte `json:"salt"`
	Nonce  []byte `json:"nonce"`
	Data   []byte `json:"data"`
}

func backupKey(passphrase string, salt []byte) ([]byte, error) {
	return scrypt.Key([]byte(passphrase), salt, 1<<15, 8, 1, 32)
}

func backupGCM(passphrase string, salt []byte) (cipher.AEAD, error) {
	key, err := backupKey(passphrase, salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// EncryptBackup 用口令加密备份
func EncryptBackup(backup *dto.Backup, passphrase string) (*EncryptedBackup, error) {
	if len([]rune(passphrase)) < MinBackupPassphrase {
		return nil, errors.New("备份口令至少 8 位")
	}
	plain, err := json.Marshal(backup)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	gcm, err := backupGCM(passphrase, salt)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return &EncryptedBackup{
		Format: BackupFormat,
		KDF:    "scrypt-32768-8-1",
		Salt:   salt,
		Nonce:  nonce,
		Data:   gcm.Seal(nil, nonce, plain, []byte(BackupFormat)),
	}, nil
}

// DecryptBackup 用口令解密备份；口令错误或文件被改动时返回错误
func DecryptBackup(e *EncryptedBackup, passphrase string) (*dto.Backup, error) {
	if e.Format != BackupFormat {
		return nil, errors.New("不支持的备份格式")
	}
	gcm, err := backupGCM(passphrase, e.Salt)
	if err != nil {
		return nil, err
	}
	if len(e.Nonce) != gcm.NonceSize() {
		return nil, errors.New("备份文件已损坏")
	}
	plain, err := gcm.Open(nil, e.Nonce, e.Data, []byte(BackupFormat))
	if err != nil {
		return nil, errors.New("备份口令不正确或文件已损坏")
	}
	var backup dto.Backup
	if err := json.Unmarshal(plain, &backup); err != nil {
		return nil, err
	}
	return &backup, nil
}
