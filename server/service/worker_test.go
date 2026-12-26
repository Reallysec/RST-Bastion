// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"

	"next-terminal/server/common/nt"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

func TestFindMyAssetByName(t *testing.T) {
	userId := "u-" + utils.UUID()[:12]
	add := func(name, protocol string, granted bool) string {
		a := model.Asset{ID: utils.UUID(), Name: name, Protocol: protocol, IP: "127.0.0.1", Port: 22, AccountType: nt.Custom}
		if err := repository.AssetRepository.Create(tctx, &a); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = repository.AssetRepository.DeleteById(tctx, a.ID) })
		if granted {
			g := model.Authorised{ID: utils.UUID(), AssetId: a.ID, UserId: userId}
			if err := tdb().Create(&g).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { tdb().Delete(&model.Authorised{}, "id = ?", g.ID) })
		}
		return a.ID
	}
	p := userId + "-"
	mine := add(p+"web", nt.SSH, true)
	add(p+"db", nt.SSH, false)
	add(p+"win", nt.RDP, true)

	got, err := WorkerService.FindMyAssetByName(tctx, p+"web", nt.SSH, userId)
	if err != nil || got.ID != mine {
		t.Fatalf("已授权资产：%v %v", got.ID, err)
	}
	for _, name := range []string{p + "db", p + "win", p + "we", p + "none", ""} {
		if got, err := WorkerService.FindMyAssetByName(tctx, name, nt.SSH, userId); err == nil {
			t.Errorf("%q 不应找到：%v", name, got.ID)
		}
	}
	if _, err := WorkerService.FindMyAssetByName(tctx, p+"web", nt.SSH, "nobody"); err == nil {
		t.Error("没有授权的用户不应找到")
	}
}
