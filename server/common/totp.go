// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package common

import (
	"bytes"
	"encoding/base64"
	"image/png"
	"time"

	"github.com/patrickmn/go-cache"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// totpQRCodeSize 二维码边长（像素）
const totpQRCodeSize = 200

func NewTOTP(issuer, account string) (*otp.Key, error) {
	return totp.Generate(totp.GenerateOpts{Issuer: issuer, AccountName: account})
}

// Validate 校验验证码。密钥为 "-" 表示未启用双因素认证
func Validate(code, secret string) bool {
	if code == "" || secret == "" || secret == "-" {
		return false
	}
	return totp.Validate(code, secret)
}

// TOTPQRCode 返回 base64 编码的 PNG 二维码
func TOTPQRCode(key *otp.Key) (string, error) {
	img, err := key.Image(totpQRCodeSize, totpQRCodeSize)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

// 已使用的验证码在有效窗口内不能再次使用，防止验证码被截获后重放。
var usedCodes = cache.New(2*time.Minute, 5*time.Minute)

// ValidateOnce 校验验证码，并把同一用户已用过的验证码在 2 分钟内标记为失效。
func ValidateOnce(userId, code, secret string) bool {
	key := userId + ":" + code
	if _, used := usedCodes.Get(key); used {
		return false
	}
	if !Validate(code, secret) {
		return false
	}
	// Add 是原子的：并发提交同一个验证码时只有一个能成功
	return usedCodes.Add(key, struct{}{}, cache.DefaultExpiration) == nil
}
