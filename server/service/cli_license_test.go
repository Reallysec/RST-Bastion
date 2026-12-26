// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"

	"next-terminal/server/config"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

// 轮换加密口令时，在线授权的心跳密钥要一并重新加密，否则轮换后心跳签名失败
func TestChangeEncryptionKeyReencryptsLicenseSecret(t *testing.T) {
	ctx := tctx
	clear := func() { tdb().Where("1 = 1").Delete(&model.LicenseState{}) }
	clear()
	t.Cleanup(clear)

	oldKey, newKey := "old-key-for-test", "new-key-for-test"
	enc, err := utils.EncryptString("hb-secret", config.DeriveEncryptionPassword(oldKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.LicenseStateRepository.Save(ctx, &model.LicenseState{LicenseID: "LIC-ROT", Mode: "online", SessionSecret: enc}); err != nil {
		t.Fatal(err)
	}
	if err := NewCli().ChangeEncryptionKey(oldKey, newKey); err != nil {
		t.Fatal(err)
	}
	st, err := repository.LicenseStateRepository.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := utils.DecryptString(st.SessionSecret, config.DeriveEncryptionPassword(newKey)); err != nil || plain != "hb-secret" {
		t.Fatalf("after rotation: %q %v", plain, err)
	}
	if _, err := utils.DecryptString(st.SessionSecret, config.DeriveEncryptionPassword(oldKey)); err == nil {
		t.Error("secret still decrypts with the old key")
	}
}
