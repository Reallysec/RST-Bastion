// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"testing"

	"next-terminal/server/common"
	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/dto"
	"next-terminal/server/env"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"

	"gorm.io/gorm"
)

// withMultiOrg 测试中切换「是否开通多组织」
func withMultiOrg(t *testing.T, on bool) {
	t.Helper()
	old := multiOrgLicensed
	multiOrgLicensed = func() bool { return on }
	t.Cleanup(func() { multiOrgLicensed = old })
}

// testOrg 新建一个组织，测试结束删除（含成员）
func testOrg(t *testing.T, name string) string {
	t.Helper()
	sys := orgctx.Background()
	o := &model.Organization{ID: utils.UUID(), Name: name + "-" + utils.UUID()[:8], Created: common.NowJsonTime()}
	if err := repository.OrganizationRepository.Create(sys, o); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = repository.OrgMemberRepository.DeleteByOrgId(sys, o.ID)
		_ = repository.OrganizationRepository.DeleteById(sys, o.ID)
	})
	return o.ID
}

func ensureDefaultOrg(t *testing.T) {
	t.Helper()
	sys := orgctx.Background()
	if ok, _ := repository.OrganizationRepository.ExistsById(sys, orgctx.DefaultOrgID); !ok {
		if err := repository.OrganizationRepository.Create(sys, &model.Organization{ID: orgctx.DefaultOrgID, Name: "默认组织", Created: common.NowJsonTime()}); err != nil {
			t.Fatal(err)
		}
	}
}

func joinOrg(t *testing.T, orgId, userId string) {
	t.Helper()
	if err := repository.OrgMemberRepository.Add(orgctx.Background(), &model.OrgMember{OrgId: orgId, UserId: userId, Created: common.NowJsonTime()}); err != nil {
		t.Fatal(err)
	}
}

// 组织上下文的确定：请求头 → 默认组织 → 第一个成员组织；成员校验；全部组织视图只给系统管理员/审计员且只读
func TestOrgResolve(t *testing.T) {
	ensureDefaultOrg(t)
	orgA, orgB := testOrg(t, "resolve-a"), testOrg(t, "resolve-b")
	u := testUser(t, "resolve")
	joinOrg(t, orgA, u.ID)
	admin := &model.User{ID: SuperAdminID}

	// 未开通：忽略请求头，固定为默认组织
	withMultiOrg(t, false)
	for _, h := range []string{"", orgB, orgctx.AllOrgs} {
		org, all, err := OrgService.Resolve(u, h, "GET")
		if err != nil || all || org != orgctx.DefaultOrgID {
			t.Fatalf("license off, header %q: %q %v %v", h, org, all, err)
		}
	}
	if !OrgService.CanActIn(orgctx.DefaultOrgID, u.ID) || OrgService.CanActIn(orgA, u.ID) {
		t.Fatal("license off: only the default org is usable")
	}

	withMultiOrg(t, true)
	if org, _, err := OrgService.Resolve(u, orgA, "POST"); err != nil || org != orgA {
		t.Fatalf("member org: %q %v", org, err)
	}
	if _, _, err := OrgService.Resolve(u, orgB, "GET"); !errors.Is(err, ErrOrgForbidden) {
		t.Fatalf("non-member org: %v", err)
	}
	if _, _, err := OrgService.Resolve(u, "no-such-org", "GET"); !errors.Is(err, ErrOrgForbidden) {
		t.Fatalf("unknown org: %v", err)
	}
	// 没有请求头：没有设置默认组织时取第一个成员组织
	if org, _, err := OrgService.Resolve(u, "", "GET"); err != nil || org != orgA {
		t.Fatalf("fallback to membership: %q %v", org, err)
	}
	// 默认组织设置为非成员组织时不使用
	u.DefaultOrgId = orgB
	if org, _, _ := OrgService.Resolve(u, "", "GET"); org != orgA {
		t.Fatalf("default org without membership used: %q", org)
	}
	u.DefaultOrgId = ""
	// 普通用户不能用全部组织视图
	if _, _, err := OrgService.Resolve(u, orgctx.AllOrgs, "GET"); !errors.Is(err, ErrOrgForbidden) {
		t.Fatalf("all view for normal user: %v", err)
	}
	// 系统管理员：可进入任何存在的组织；全部组织视图只读
	if org, _, err := OrgService.Resolve(admin, orgB, "DELETE"); err != nil || org != orgB {
		t.Fatalf("system admin enters org: %q %v", org, err)
	}
	if _, all, err := OrgService.Resolve(admin, orgctx.AllOrgs, "GET"); err != nil || !all {
		t.Fatalf("system admin all view: %v %v", all, err)
	}
	if _, _, err := OrgService.Resolve(admin, orgctx.AllOrgs, "POST"); !errors.Is(err, ErrOrgAllReadOnly) {
		t.Fatalf("all view write: %v", err)
	}
	// 没有任何成员关系的普通用户没有可用组织
	lonely := testUser(t, "lonely")
	if org, all, err := OrgService.Resolve(lonely, "", "GET"); err != nil || all || org != "" {
		t.Fatalf("user without org: %q %v %v", org, all, err)
	}
}

// 跨组织隔离：组织 A 的上下文中按 ID 读写组织 B 的资产、会话、授权都查不到
func TestCrossOrgIsolation(t *testing.T) {
	ensureDefaultOrg(t)
	withMultiOrg(t, true)
	withTicketLicense(t, true)
	orgA, orgB := testOrg(t, "iso-a"), testOrg(t, "iso-b")
	ctxA, ctxB := orgctx.WithOrg(context.Background(), orgA), orgctx.WithOrg(context.Background(), orgB)
	userA, userB := testUser(t, "iso-ua"), testUser(t, "iso-ub")
	joinOrg(t, orgA, userA.ID)
	joinOrg(t, orgB, userB.ID)

	// 资产
	assetB := &model.Asset{ID: utils.UUID(), Name: "iso-asset-" + utils.UUID()[:8], Protocol: "ssh", IP: "10.9.9.10", Port: 22, AccountType: "custom", Created: common.NowJsonTime()}
	if err := repository.AssetRepository.Create(ctxB, assetB); err != nil {
		t.Fatal(err)
	}
	if assetB.OrgId != orgB {
		t.Fatalf("asset org = %q", assetB.OrgId)
	}
	t.Cleanup(func() { _ = AssetService.DeleteById(ctxB, assetB.ID) })
	if _, err := repository.AssetRepository.FindById(ctxA, assetB.ID); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("read asset of other org: %v", err)
	}
	_ = AssetService.UpdateById(ctxA, assetB.ID, maps.Map{"name": "hacked", "protocol": "ssh", "ip": "10.9.9.10", "port": 22, "accountType": "custom"})
	_ = AssetService.DeleteById(ctxA, assetB.ID)
	if a, err := repository.AssetRepository.FindById(ctxB, assetB.ID); err != nil || a.Name != assetB.Name {
		t.Fatalf("asset of org B changed from org A: %+v %v", a, err)
	}
	if items, _, err := repository.AssetRepository.Find(ctxA, 1, 1000, "", "", "", "", "", "", "", "", "", nil); err == nil {
		for _, it := range items {
			if it.ID == assetB.ID {
				t.Fatal("asset of org B listed in org A")
			}
		}
	}

	// 授权：B 内的授权在 A 内查不到；A 内不能引用 B 的资产，也不能授权给不是 A 成员的用户
	grant := &model.Authorised{ID: utils.Sign([]string{assetB.ID, userB.ID, ""}), AssetId: assetB.ID, UserId: userB.ID, Created: common.NowJsonTime()}
	if err := repository.AuthorisedRepository.Create(ctxB, grant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.AuthorisedRepository.DeleteById(ctxB, grant.ID) })
	if g, _ := AuthorisedService.GetAuthorised(ctxA, userB.ID, assetB.ID); g != nil {
		t.Fatal("grant of org B visible in org A")
	}
	if g, _ := AuthorisedService.GetAuthorised(ctxB, userB.ID, assetB.ID); g == nil {
		t.Fatal("grant not visible in its own org")
	}
	if err := AuthorisedService.AuthorisedAssets(ctxA, &dto.AuthorisedAsset{AssetIds: []string{assetB.ID}, UserId: userA.ID}); err == nil {
		t.Fatal("granted an asset of another org")
	}
	assetA := testAssetIn(t, ctxA, "iso-asset-a")
	if err := AuthorisedService.AuthorisedAssets(ctxA, &dto.AuthorisedAsset{AssetIds: []string{assetA.ID}, UserId: userB.ID}); err == nil {
		t.Fatal("granted to a user outside the org")
	}

	// 会话
	sessB := &model.Session{ID: utils.UUID(), AssetId: assetB.ID, Creator: userB.ID, Status: nt.Disconnected, Protocol: nt.SSH}
	if err := repository.SessionRepository.Create(ctxB, sessB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.SessionRepository.DeleteById(ctxB, sessB.ID) })
	if _, err := repository.SessionRepository.FindById(ctxA, sessB.ID); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("read session of other org: %v", err)
	}
	if err := SessionService.DeleteByIds(ctxA, []string{sessB.ID}); err == nil {
		if _, err := repository.SessionRepository.FindById(ctxB, sessB.ID); err != nil {
			t.Fatal("session of org B deleted from org A")
		}
	}
}

func testAssetIn(t *testing.T, ctx context.Context, name string) *model.Asset {
	t.Helper()
	a := &model.Asset{ID: utils.UUID(), Name: name + "-" + utils.UUID()[:8], Protocol: "ssh", IP: "10.9.9.11", Port: 22, AccountType: "custom", Created: common.NowJsonTime()}
	if err := repository.AssetRepository.Create(ctx, a); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = AssetService.DeleteById(ctx, a.ID) })
	return a
}

// 迁移幂等：重复执行不报错；没有组织的行归入默认组织；用户加入默认组织只做一次且不重复
func TestOrgMigrateIdempotent(t *testing.T) {
	sys := orgctx.Background()
	db := env.GetDB()
	u := testUser(t, "migrate")
	_ = repository.PropertyRepository.DeleteByName(sys, propOrgMigration)
	id := utils.UUID()
	if err := db.Exec("insert into commands (id, name, content, org_id) values (?, ?, ?, '')", id, "migrate-"+id[:8], "ls").Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Exec("delete from commands where id = ?", id) })

	for i := 0; i < 2; i++ {
		if err := OrgService.Migrate(); err != nil {
			t.Fatalf("migrate #%d: %v", i+1, err)
		}
	}
	if ok, _ := repository.OrganizationRepository.ExistsById(sys, orgctx.DefaultOrgID); !ok {
		t.Fatal("default org not created")
	}
	var org string
	db.Raw("select org_id from commands where id = ?", id).Scan(&org)
	if org != orgctx.DefaultOrgID {
		t.Fatalf("row org = %q", org)
	}
	var n int64
	db.Model(&model.OrgMember{}).Where("org_id = ? and user_id = ?", orgctx.DefaultOrgID, u.ID).Count(&n)
	if n != 1 {
		t.Fatalf("membership rows = %d", n)
	}
	if p, err := repository.PropertyRepository.FindByName(sys, propOrgMigration); err != nil || p.Value != "1" {
		t.Fatalf("migration flag: %+v %v", p, err)
	}
	// 已标记完成后新建的用户不会被迁移自动加入（由建号流程负责）
	late := testUser(t, "migrate-late")
	if err := OrgService.Migrate(); err != nil {
		t.Fatal(err)
	}
	db.Model(&model.OrgMember{}).Where("user_id = ?", late.ID).Count(&n)
	if n != 0 {
		t.Fatalf("late user joined by migration: %d", n)
	}
	// 内置组织角色
	if err := RoleService.CreateDefaultRoles(); err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{RoleOrgAdmin, RoleOrgAuditor} {
		if ok, _ := repository.RoleRepository.ExistsById(sys, r); !ok {
			t.Fatalf("builtin role %s missing", r)
		}
	}
	for _, m := range orgAdminMenus() {
		if IsSystemOnlyMenu(m) {
			t.Fatalf("org admin has system menu %s", m)
		}
	}
}
