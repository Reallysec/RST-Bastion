// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"

	"next-terminal/server/model"
)

func TestAccountAllowed(t *testing.T) {
	if !AccountAllowed(nil, "root") || !AccountAllowed(&model.Authorised{}, "root") {
		t.Fatal("unrestricted grant must allow every account")
	}
	g := &model.Authorised{Accounts: "deploy, ops"}
	if !AccountAllowed(g, "ops") || AccountAllowed(g, "root") {
		t.Fatal("restricted grant matched wrong accounts")
	}
}

func TestNormalizeAccountNames(t *testing.T) {
	if got := normalizeAccountNames(" root，deploy,root\n ops ,"); got != "root,deploy,ops" {
		t.Fatalf("got %q", got)
	}
}

func TestNormalizeAccount(t *testing.T) {
	a := &model.AssetAccount{AccountType: "custom", Username: " ops "}
	if err := normalizeAccount(a); err != nil || a.Name != "ops" || a.PrivateKey != "-" || a.Password != "-" {
		t.Fatalf("custom: %v %+v", err, a)
	}
	if err := normalizeAccount(&model.AssetAccount{AccountType: "credential", Name: "x"}); err == nil {
		t.Fatal("credential account without credential accepted")
	}
	if err := normalizeAccount(&model.AssetAccount{AccountType: "bogus", Name: "x", Username: "u"}); err == nil {
		t.Fatal("unknown type accepted")
	}
}
