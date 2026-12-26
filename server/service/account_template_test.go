// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"testing"

	"next-terminal/server/model"
)

func TestNormalizeTemplate(t *testing.T) {
	tpl := &model.AccountTemplate{Name: "ops", Username: "ops", SecretType: model.SecretTypePassword, SecretPolicy: model.SecretPolicyRandom, Password: "ignored"}
	if err := normalizeTemplate(tpl); err != nil || tpl.Password != "-" || tpl.Protocols != "ssh" || tpl.PasswordLength != defaultGeneratedPasswordLength {
		t.Fatalf("%v %+v", err, tpl)
	}
	if err := normalizeTemplate(&model.AccountTemplate{Username: "x", SecretType: model.SecretTypePassword, SecretPolicy: model.SecretPolicyFixed}); err == nil {
		t.Fatal("fixed password template without password accepted")
	}
	if err := normalizeTemplate(&model.AccountTemplate{Username: "x", SecretType: model.SecretTypeSSHKey, SecretPolicy: model.SecretPolicyFixed, PrivateKey: "junk"}); err == nil {
		t.Fatal("invalid private key accepted")
	}
	if err := normalizeTemplate(&model.AccountTemplate{Username: "x", SecretType: model.SecretTypeSSHKey, SecretPolicy: model.SecretPolicyRandom, Protocols: "ssh,rdp"}); err == nil {
		t.Fatal("key template for rdp accepted")
	}
	if err := normalizeTemplate(&model.AccountTemplate{Username: "bad name", SecretType: model.SecretTypePassword, SecretPolicy: model.SecretPolicyRandom}); err == nil {
		t.Fatal("bad username accepted")
	}
}

// 资产保存后的处理由企业版登记：没有登记时不出错，备份恢复期间不触发
func TestAssetSavedHook(t *testing.T) {
	old := assetSavedHook
	t.Cleanup(func() { assetSavedHook = old })
	assetSavedHook = nil
	assetSaved(tctx, "a1")

	var got []string
	assetSavedHook = func(_ context.Context, id string) { got = append(got, id) }
	assetSaved(WithoutTemplateApply(tctx), "a1")
	assetSaved(tctx, "a2")
	if len(got) != 1 || got[0] != "a2" {
		t.Fatalf("hook calls = %v", got)
	}
}
