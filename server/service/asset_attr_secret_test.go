// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"strings"
	"testing"

	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

// 资产属性中的 SOCKS 代理密码：写入即加密，读取时解密；历史明文在启动迁移时加密
func TestSecretAssetAttributesEncryptedAtRest(t *testing.T) {
	ctx := tctx
	asset := model.Asset{ID: utils.UUID(), Name: "attr-secret-test", Protocol: nt.SSH, IP: "127.0.0.1", Port: 22}
	if err := tdb().Create(&asset).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = repository.AssetRepository.DeleteAttrByAssetId(ctx, asset.ID)
		tdb().Delete(&asset)
	})

	m := maps.Map{nt.SocksProxyEnable: "true", nt.SocksProxyHost: "10.0.0.1", nt.SocksProxyPassword: "socks-pass"}
	if err := repository.AssetRepository.UpdateAttributes(ctx, asset.ID, nt.SSH, m); err != nil {
		t.Fatal(err)
	}
	raw := func() string {
		var a model.AssetAttribute
		if err := tdb().Where("asset_id = ? and name = ?", asset.ID, nt.SocksProxyPassword).First(&a).Error; err != nil {
			t.Fatal(err)
		}
		return a.Value
	}
	if v := raw(); !strings.HasPrefix(v, "v2:") || strings.Contains(v, "socks-pass") {
		t.Fatalf("secret attribute stored as %q", v)
	}
	attrs, err := repository.AssetRepository.FindAssetAttrMapByAssetId(ctx, asset.ID)
	if err != nil {
		t.Fatal(err)
	}
	if attrs[nt.SocksProxyPassword] != "socks-pass" || attrs[nt.SocksProxyHost] != "10.0.0.1" {
		t.Fatalf("decrypted attributes: %v", attrs)
	}

	// 历史版本的明文
	if err := repository.AssetRepository.UpdateAttributeValue(ctx, asset.ID, nt.SocksProxyPassword, "legacy-plain"); err != nil {
		t.Fatal(err)
	}
	if err := EncryptPlaintextAttributes(); err != nil {
		t.Fatal(err)
	}
	if v := raw(); !strings.HasPrefix(v, "v2:") {
		t.Fatalf("plaintext not migrated: %q", v)
	}
	before := raw()
	if err := EncryptPlaintextAttributes(); err != nil {
		t.Fatal(err)
	}
	if raw() != before {
		t.Fatal("migration is not idempotent")
	}
	attrs, _ = repository.AssetRepository.FindAssetAttrMapByAssetId(ctx, asset.ID)
	if attrs[nt.SocksProxyPassword] != "legacy-plain" {
		t.Fatalf("migrated value: %q", attrs[nt.SocksProxyPassword])
	}

	// 接口写入的 "v2:..." 也要加密（不能把别处的密文填进来让系统解密），读回的是原样的字符串
	m[nt.SocksProxyPassword] = before
	if err := repository.AssetRepository.UpdateAttributes(ctx, asset.ID, nt.SSH, m); err != nil {
		t.Fatal(err)
	}
	if raw() == before {
		t.Fatal("v2-prefixed input stored without encryption")
	}
	attrs, _ = repository.AssetRepository.FindAssetAttrMapByAssetId(ctx, asset.ID)
	if attrs[nt.SocksProxyPassword] != before {
		t.Fatalf("round trip: %q", attrs[nt.SocksProxyPassword])
	}

	// 解密失败时更新资产中止，不清掉原有的密钥类属性
	if err := repository.AssetRepository.UpdateAttributeValue(ctx, asset.ID, nt.SocksProxyPassword, "v2:broken"); err != nil {
		t.Fatal(err)
	}
	update := func() error {
		return AssetService.UpdateById(tctx, asset.ID, maps.Map{"name": asset.Name, "protocol": nt.SSH, "ip": asset.IP, "port": 22,
			nt.SocksProxyEnable: "true", nt.SocksProxyHost: "10.0.0.1"})
	}
	if err := update(); err == nil {
		t.Fatal("update succeeded with undecryptable attributes")
	}
	if raw() != "v2:broken" {
		t.Fatal("secret attribute wiped")
	}
	// 能解密时同样的更新成功，留空的密钥类属性沿用原值
	if err := repository.AssetRepository.UpdateAttributeValue(ctx, asset.ID, nt.SocksProxyPassword, before); err != nil {
		t.Fatal(err)
	}
	if err := update(); err != nil {
		t.Fatalf("update: %v", err)
	}
	attrs, _ = repository.AssetRepository.FindAssetAttrMapByAssetId(ctx, asset.ID)
	if attrs[nt.SocksProxyPassword] != "legacy-plain" {
		t.Fatalf("kept value: %q", attrs[nt.SocksProxyPassword])
	}
}
