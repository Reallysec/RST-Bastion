// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package utils

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

// 凭证加密格式：
//
//	v2（当前）："v2:" + base64(nonce || AES-256-GCM 密文)，密钥为 sha256(key)，每次加密使用随机 nonce，带完整性校验。
//	v1（旧版）：base64(AES-CBC 密文)，IV 等于密钥。仅用于读取历史数据，启动时自动迁移为 v2。
const secretV2Prefix = "v2:"

var ErrDecrypt = errors.New("解密失败：加密密钥不正确或数据已损坏")

func gcmFor(key []byte) (cipher.AEAD, error) {
	k := sha256.Sum256(key)
	block, err := aes.NewCipher(k[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// EncryptString 使用 v2 格式加密。
func EncryptString(plain string, key []byte) (string, error) {
	aead, err := gcmFor(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(plain), nil)
	return secretV2Prefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptString 解密 v2 或旧版 v1 格式。
func DecryptString(stored string, key []byte) (string, error) {
	if strings.HasPrefix(stored, secretV2Prefix) {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, secretV2Prefix))
		if err != nil {
			return "", ErrDecrypt
		}
		aead, err := gcmFor(key)
		if err != nil {
			return "", err
		}
		if len(raw) < aead.NonceSize() {
			return "", ErrDecrypt
		}
		plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], nil)
		if err != nil {
			return "", ErrDecrypt
		}
		return string(plain), nil
	}
	raw, err := base64.StdEncoding.DecodeString(stored)
	if err != nil {
		return "", ErrDecrypt
	}
	plain, err := AesDecryptCBC(raw, key)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// IsLegacySecret 判断是否为需要迁移的旧格式密文。
func IsLegacySecret(stored string) bool {
	return stored != "" && stored != "-" && !strings.HasPrefix(stored, secretV2Prefix)
}
