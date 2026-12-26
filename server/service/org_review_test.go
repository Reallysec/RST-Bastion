// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/env"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

// 原生客户端令牌在保存之前就带上组织
func TestNativeTokenOrgSetBeforeStore(t *testing.T) {
	tok, _, err := newNativeTokenStore().mint("u-org", "a-org", "acc", nt.SSH, nativeBinding{orgId: "org-x"})
	if err != nil {
		t.Fatal(err)
	}
	if tok.OrgId != "org-x" {
		t.Fatalf("token org = %q", tok.OrgId)
	}
}

// 旧 tenants 表中很短的 ID 不会让迁移崩溃
func TestMigrateShortTenantId(t *testing.T) {
	db := env.GetDB()
	sys := orgctx.Background()
	if db.Migrator().HasTable("tenants") {
		t.Skip("tenants table already exists")
	}
	if err := db.Exec("create table tenants (id varchar(36) primary key, name varchar(100), created datetime)").Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Exec("drop table tenants") })
	name := "dup-" + utils.UUID()[:6]
	dup := &model.Organization{ID: utils.UUID(), Name: name, Created: common.NowJsonTime()}
	if err := repository.OrganizationRepository.Create(sys, dup); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = repository.OrganizationRepository.DeleteById(sys, dup.ID)
		_ = repository.OrganizationRepository.DeleteById(sys, "t1")
	})
	// 与已有组织同名，需要加 ID 后缀
	db.Exec("insert into tenants (id, name) values ('t1', ?)", name)
	if err := OrgService.Migrate(); err != nil {
		t.Fatal(err)
	}
	if ok, _ := repository.OrganizationRepository.ExistsById(sys, "t1"); !ok {
		t.Fatal("tenant not migrated")
	}
}
