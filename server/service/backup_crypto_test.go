// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"bytes"
	"encoding/json"
	"testing"

	"next-terminal/server/dto"
	"next-terminal/server/model"
)

const backupSecret = "cred-secret-f4a7"

func sampleBackup() *dto.Backup {
	return &dto.Backup{Credentials: []model.Credential{{ID: "c1", Name: "prod", Username: "root", Password: backupSecret}}}
}

func TestBackupRoundTripHidesSecrets(t *testing.T) {
	enc, err := EncryptBackup(sampleBackup(), "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	file, err := json.Marshal(enc)
	if err != nil {
		t.Fatal(err)
	}
	// 导出的文件里不能出现明文凭证
	if bytes.Contains(file, []byte(backupSecret)) || bytes.Contains(file, []byte(`"credentials"`)) {
		t.Fatalf("exported file leaks plaintext: %s", file)
	}

	var parsed EncryptedBackup
	if err := json.Unmarshal(file, &parsed); err != nil {
		t.Fatal(err)
	}
	got, err := DecryptBackup(&parsed, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Credentials) != 1 || got.Credentials[0].Password != backupSecret {
		t.Fatalf("round trip lost data: %+v", got.Credentials)
	}
}

func TestBackupRejectsWrongPassphraseAndTampering(t *testing.T) {
	enc, err := EncryptBackup(sampleBackup(), "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptBackup(enc, "wrong horse"); err == nil {
		t.Fatal("wrong passphrase decrypted the backup")
	}

	tampered := *enc
	tampered.Data = append([]byte(nil), enc.Data...)
	tampered.Data[0] ^= 1
	if _, err := DecryptBackup(&tampered, "correct horse"); err == nil {
		t.Fatal("tampered backup decrypted")
	}

	other := *enc
	other.Format = "plain"
	if _, err := DecryptBackup(&other, "correct horse"); err == nil {
		t.Fatal("unknown format accepted")
	}
}

func TestBackupPassphraseMinimum(t *testing.T) {
	if _, err := EncryptBackup(sampleBackup(), "short"); err == nil {
		t.Fatal("passphrase shorter than MinBackupPassphrase accepted")
	}
	// 按字符计，不按字节：8 个汉字可以
	if _, err := EncryptBackup(sampleBackup(), "八个汉字的备份口令"); err != nil {
		t.Fatal(err)
	}
}
