// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"

	"next-terminal/server/common/maps"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

func TestAssetCheckBindings(t *testing.T) {
	ctx := tctx
	owner, other := utils.UUID(), utils.UUID()
	cred := model.Credential{ID: utils.UUID(), Name: "bind-test", Type: "custom", Username: "root", Password: "-", PrivateKey: "-", Passphrase: "-", Owner: owner}
	if err := repository.CredentialRepository.Create(ctx, &cred); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.CredentialRepository.DeleteById(ctx, cred.ID) })

	asset := func(extra maps.Map) maps.Map {
		m := maps.Map{"name": "a", "protocol": "ssh", "ip": "10.0.0.1", "port": 22, "accountType": "credential", "credentialId": cred.ID}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}

	if err := AssetService.CheckBindings(ctx, other, asset(nil), nil); err == nil {
		t.Fatal("non-owner bound someone else's credential")
	}
	if err := AssetService.CheckBindings(ctx, owner, asset(nil), nil); err != nil {
		t.Fatalf("owner rejected: %v", err)
	}
	if err := AssetService.CheckBindings(ctx, SuperAdminID, asset(nil), nil); err != nil && SuperAdminID != "" {
		t.Fatalf("super admin rejected: %v", err)
	}

	// 已绑定凭证的资产：非所有者改地址被拒，不改地址可以编辑
	existing := &model.Asset{ID: utils.UUID(), Protocol: "ssh", IP: "10.0.0.1", Port: 22, AccountType: "credential", CredentialId: cred.ID, AccessGatewayId: "-"}
	if err := AssetService.CheckBindings(ctx, other, asset(nil), existing); err != nil {
		t.Fatalf("unchanged edit rejected: %v", err)
	}
	if err := AssetService.CheckBindings(ctx, other, asset(maps.Map{"ip": "203.0.113.9"}), existing); err == nil {
		t.Fatal("non-owner moved a credential-bound asset")
	}

	if err := AssetService.CheckBindings(ctx, owner, asset(maps.Map{"accessGatewayId": utils.UUID()}), nil); err == nil {
		t.Fatal("unknown gateway accepted")
	}

	rdp := func(drive string) maps.Map {
		return maps.Map{"name": "r", "protocol": "rdp", "ip": "10.0.0.2", "port": 3389, "accountType": "custom", "enable-drive": "true", "drive-path": drive}
	}
	for _, bad := range []string{"..", "../..", "a/b", utils.UUID()} {
		if err := AssetService.CheckBindings(ctx, owner, rdp(bad), nil); err == nil {
			t.Fatalf("drive-path %q accepted", bad)
		}
	}
	mine := model.Storage{ID: utils.UUID(), Name: "bind-test", Owner: owner}
	if err := repository.StorageRepository.Create(ctx, &mine); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.StorageRepository.DeleteById(ctx, mine.ID) })
	if err := AssetService.CheckBindings(ctx, owner, rdp(mine.ID), nil); err != nil {
		t.Fatalf("own storage rejected: %v", err)
	}
	if err := AssetService.CheckBindings(ctx, other, rdp(mine.ID), nil); err == nil {
		t.Fatal("someone else's private storage accepted")
	}
}
