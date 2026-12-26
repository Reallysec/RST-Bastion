// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"

	"next-terminal/server/model"
)

func TestSmtpImplicitTLS(t *testing.T) {
	for port, want := range map[string]bool{"465": true, " 465 ": true, "25": false, "587": false, "": false, "abc": false} {
		if smtpImplicitTLS(port) != want {
			t.Errorf("%q", port)
		}
	}
}

func TestNormalizeCustomAccount(t *testing.T) {
	a := model.Asset{PrivateKey: "k", Passphrase: "p", CredentialId: "c"}
	normalizeCustomAccount(&a)
	if a.Username != "-" || a.Password != "-" || a.PrivateKey != "-" || a.Passphrase != "-" || a.CredentialId != "-" {
		t.Errorf("%+v", a)
	}
	a = model.Asset{Username: "root", Password: "pw"}
	normalizeCustomAccount(&a)
	if a.Username != "root" || a.Password != "pw" {
		t.Error("已填写的账号密码应保留")
	}
}
