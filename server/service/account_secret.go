// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

// 随机密码的字符集。符号只取 shell、chpasswd、RDP 客户端都不需要转义的字符（不含引号、反斜杠、$、空格、冒号）
var passwordCharsets = map[string]string{
	"upper":  "ABCDEFGHJKLMNPQRSTUVWXYZ",
	"lower":  "abcdefghijkmnopqrstuvwxyz",
	"digit":  "23456789",
	"symbol": "!@#%^*-_=+.,?~",
}

var passwordCharsetOrder = []string{"upper", "lower", "digit", "symbol"}

const (
	defaultGeneratedPasswordLength = 20
	minGeneratedPasswordLength     = 8
	maxGeneratedPasswordLength     = 64
	defaultPasswordCharset         = "upper,lower,digit,symbol"
)

// normalizePasswordPolicy 校验并补全密码规则，返回规范化后的字符集
func normalizePasswordPolicy(length int, charset string) (int, string, error) {
	if length == 0 {
		length = defaultGeneratedPasswordLength
	}
	if length < minGeneratedPasswordLength || length > maxGeneratedPasswordLength {
		return 0, "", errors.New("密码长度需在 8 到 64 之间")
	}
	if strings.TrimSpace(charset) == "" {
		charset = defaultPasswordCharset
	}
	selected := map[string]bool{}
	for _, c := range strings.Split(charset, ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if _, ok := passwordCharsets[c]; !ok {
			return 0, "", errors.New("未知的密码字符集")
		}
		selected[c] = true
	}
	var out []string
	for _, c := range passwordCharsetOrder {
		if selected[c] {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return 0, "", errors.New("请至少选择一种密码字符")
	}
	if len(out) > length {
		return 0, "", errors.New("密码长度不能少于所选字符种类数")
	}
	return length, strings.Join(out, ","), nil
}

const sshKeyComment = "rst-bastion"

func authorizedKeyLine(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " " + sshKeyComment
}

// PublicKeyOf 由私钥得到 authorized_keys 格式公钥
func PublicKeyOf(privateKey, passphrase string) (string, error) {
	var signer ssh.Signer
	var err error
	if isSecret(passphrase) {
		signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(privateKey), []byte(passphrase))
	} else {
		signer, err = ssh.ParsePrivateKey([]byte(privateKey))
	}
	if err != nil {
		return "", errors.New("私钥格式不正确")
	}
	return authorizedKeyLine(signer.PublicKey()), nil
}
