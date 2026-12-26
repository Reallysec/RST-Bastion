// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"testing"

	"next-terminal/server/model"
)

func TestAssetFindKeywordMatchesNameOrAddress(t *testing.T) {
	ctx := tctx
	rows := []model.Asset{
		{ID: "kw-name-f4a7", Name: "kw-web-f4a7", Protocol: "ssh", IP: "10.9.1.1", Port: 22, AccountType: "custom", Username: "root", Password: "-"},
		{ID: "kw-ip-f4a7", Name: "db-f4a7", Protocol: "ssh", IP: "10.9.2.8", Port: 22, AccountType: "custom", Username: "root", Password: "-"},
	}
	for i := range rows {
		if err := AssetRepository.Create(ctx, &rows[i]); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, row := range rows {
			_ = AssetRepository.DeleteById(ctx, row.ID)
		}
	})

	byName, _, err := AssetRepository.Find(ctx, 1, 20, "", "kw-web-f4a7", "", "", "", "", "", "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(byName) != 1 || byName[0].ID != "kw-name-f4a7" {
		t.Fatalf("name keyword: %+v", byName)
	}

	byIP, _, err := AssetRepository.Find(ctx, 1, 20, "", "10.9.2.8", "", "", "", "", "", "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(byIP) != 1 || byIP[0].ID != "kw-ip-f4a7" {
		t.Fatalf("address keyword: %+v", byIP)
	}

	// 旧的 name 条件不能误匹配地址
	onlyName, _, err := AssetRepository.Find(ctx, 1, 20, "10.9.2.8", "", "", "", "", "", "", "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(onlyName) != 0 {
		t.Fatalf("name filter matched an address: %+v", onlyName)
	}

	// % 和 _ 按字面匹配，不是通配符
	for _, kw := range []string{"%", "_", "kw_web"} {
		got, _, err := AssetRepository.Find(ctx, 1, 20, "", kw, "", "", "", "", "", "", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		// 测试库是共用的，只检查本测试的两条资产没被匹配到
		for _, a := range got {
			if a.ID == rows[0].ID || a.ID == rows[1].ID {
				t.Fatalf("keyword %q matched as a wildcard: %+v", kw, a)
			}
		}
	}
}
