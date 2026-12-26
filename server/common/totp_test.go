// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package common

import (
	"bytes"
	"encoding/base64"
	"image/png"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func TestTOTPValidate(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXP"
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !Validate(code, secret) {
		t.Fatal("正确的验证码未通过")
	}
	old, _ := totp.GenerateCode(secret, time.Now().Add(-10*time.Minute))
	for _, c := range [][2]string{{"", secret}, {code, ""}, {code, "-"}, {"abc", secret}, {code, "!!"}} {
		if Validate(c[0], c[1]) {
			t.Errorf("不应通过：%v", c)
		}
	}
	if old != code && Validate(old, secret) {
		t.Error("过期的验证码不应通过")
	}
	if !ValidateOnce("u1", code, secret) || ValidateOnce("u1", code, secret) {
		t.Error("同一验证码只能使用一次")
	}
	if !ValidateOnce("u2", code, secret) {
		t.Error("不同用户互不影响")
	}
}

func TestNewTOTP(t *testing.T) {
	key, err := NewTOTP("RST Bastion", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if key.Issuer() != "RST Bastion" || key.AccountName() != "alice" || key.Secret() == "" {
		t.Fatalf("%s", key.URL())
	}
	code, err := totp.GenerateCode(key.Secret(), time.Now())
	if err != nil || !Validate(code, key.Secret()) {
		t.Fatal("新密钥生成的验证码应通过校验")
	}
	s, err := TOTPQRCode(key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil || img.Bounds().Dx() != 200 || img.Bounds().Dy() != 200 {
		t.Fatalf("二维码应为 200×200 的 PNG：%v", err)
	}
}
