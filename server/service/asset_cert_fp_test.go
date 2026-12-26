// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"

	"next-terminal/server/common/guacamole"
	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

// 保存资产表单时没有提交证书指纹：沿用首次连接记录的指纹；显式提交空字符串：清空（重置）；连接地址变了：不沿用
func TestUpdateAssetKeepsRecordedCertFingerprint(t *testing.T) {
	ctx := tctx
	asset := model.Asset{ID: utils.UUID(), Name: "rdp-fp-keep", Protocol: nt.RDP, IP: "127.0.0.1", Port: 3389, AccountType: "custom"}
	if err := tdb().Create(&asset).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = repository.AssetRepository.DeleteAttrByAssetId(ctx, asset.ID)
		tdb().Delete(&asset)
	})
	fp := func() string {
		attrs, err := repository.AssetRepository.FindAssetAttrMapByAssetId(ctx, asset.ID)
		if err != nil {
			t.Fatal(err)
		}
		return attrs[guacamole.CertFingerprints]
	}
	update := func(ip string, extra maps.Map) {
		m := maps.Map{"name": asset.Name, "protocol": nt.RDP, "ip": ip, "port": 3389, "accountType": "custom",
			guacamole.VerifyCert: "true", guacamole.CertTofu: "true"}
		for k, v := range extra {
			m[k] = v
		}
		if err := AssetService.UpdateById(tctx, asset.ID, m); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := repository.AssetRepository.SetAttributeIfEmpty(ctx, asset.ID, guacamole.CertFingerprints, "sha256:aa"); err != nil {
		t.Fatal(err)
	}
	update("127.0.0.1", nil)
	if fp() != "sha256:aa" {
		t.Fatalf("recorded fingerprint lost on save: %q", fp())
	}
	update("127.0.0.1", maps.Map{guacamole.CertFingerprints: ""})
	if fp() != "" {
		t.Fatalf("explicit clear ignored: %q", fp())
	}
	if _, _, err := repository.AssetRepository.SetAttributeIfEmpty(ctx, asset.ID, guacamole.CertFingerprints, "sha256:bb"); err != nil {
		t.Fatal(err)
	}
	update("127.0.0.2", nil)
	if fp() != "" {
		t.Fatalf("fingerprint kept after address change: %q", fp())
	}
}
