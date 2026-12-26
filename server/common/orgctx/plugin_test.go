// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package orgctx

import (
	"context"
	"errors"
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

type scopedThing struct {
	ID    string `gorm:"primaryKey;type:varchar(36)"`
	Name  string
	OrgId string `gorm:"type:varchar(36);index"`
}

func (scopedThing) TableName() string { return "scoped_things" }

func testDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file::memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := Register(db); err != nil {
		t.Fatal(err)
	}
	RegisterTables("scoped_things")
	if err := db.AutoMigrate(&scopedThing{}); err != nil {
		t.Fatal(err)
	}
	sys := db.WithContext(Background())
	for _, r := range []scopedThing{{"a1", "x", "A"}, {"a2", "y", "A"}, {"b1", "x", "B"}} {
		if err := sys.Create(&r).Error; err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func TestScopeFailsClosedWithoutOrg(t *testing.T) {
	db := testDB(t)
	var out []scopedThing
	for _, ctx := range []context.Context{context.Background(), context.TODO(), WithOrg(context.Background(), "")} {
		if err := db.WithContext(ctx).Find(&out).Error; !errors.Is(err, ErrNoOrg) {
			t.Fatalf("query without org: %v", err)
		}
		var n int64
		if err := db.WithContext(ctx).Model(&scopedThing{}).Count(&n).Error; !errors.Is(err, ErrNoOrg) {
			t.Fatalf("count without org: %v", err)
		}
		if err := db.WithContext(ctx).Where("id = ?", "b1").Delete(&scopedThing{}).Error; !errors.Is(err, ErrNoOrg) {
			t.Fatalf("delete without org: %v", err)
		}
		if err := db.WithContext(ctx).Model(&scopedThing{}).Where("id = ?", "b1").Update("name", "z").Error; !errors.Is(err, ErrNoOrg) {
			t.Fatalf("update without org: %v", err)
		}
		if err := db.WithContext(ctx).Create(&scopedThing{ID: "n1"}).Error; !errors.Is(err, ErrNoOrg) {
			t.Fatalf("create without org: %v", err)
		}
	}
}

func TestScopeFiltersReadsAndWrites(t *testing.T) {
	db := testDB(t)
	a := db.WithContext(WithOrg(context.Background(), "A"))
	var out []scopedThing
	if err := a.Find(&out).Error; err != nil || len(out) != 2 {
		t.Fatalf("org A sees %d rows: %v", len(out), err)
	}
	// OR 条件不能绕过组织条件
	out = nil
	if err := a.Where("name = ?", "x").Or("name = ?", "y").Find(&out).Error; err != nil || len(out) != 2 {
		t.Fatalf("or query: %d %v", len(out), err)
	}
	for _, r := range out {
		if r.OrgId != "A" {
			t.Fatalf("leaked row %+v", r)
		}
	}
	// 按 ID 猜测其他组织的行
	var one scopedThing
	if err := a.Where("id = ?", "b1").First(&one).Error; !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("read other org by id: %v", err)
	}
	if res := a.Model(&scopedThing{}).Where("id = ?", "b1").Update("name", "hacked"); res.Error != nil || res.RowsAffected != 0 {
		t.Fatalf("update other org: %v %d", res.Error, res.RowsAffected)
	}
	if res := a.Where("id = ?", "b1").Delete(&scopedThing{}); res.Error != nil || res.RowsAffected != 0 {
		t.Fatalf("delete other org: %v %d", res.Error, res.RowsAffected)
	}
	// 按主键删除（gorm 自己追加主键条件）
	if res := a.Delete(&scopedThing{ID: "b1"}); res.Error != nil || res.RowsAffected != 0 {
		t.Fatalf("delete by pk other org: %v %d", res.Error, res.RowsAffected)
	}
	// 别名
	var n int64
	if err := a.Table("scoped_things as s").Where("s.name = ?", "x").Count(&n).Error; err != nil || n != 1 {
		t.Fatalf("alias count: %d %v", n, err)
	}
	// 更新不能把行移到其他组织
	if err := a.Model(&scopedThing{}).Where("id = ?", "a1").Updates(map[string]interface{}{"org_id": "B"}).Error; !errors.Is(err, ErrOrgMismatch) {
		t.Fatalf("move row by map: %v", err)
	}
	if err := a.Updates(&scopedThing{ID: "a1", OrgId: "B"}).Error; !errors.Is(err, ErrOrgMismatch) {
		t.Fatalf("move row by struct: %v", err)
	}
	// 新建自动填入当前组织；指定其他组织报错
	r := scopedThing{ID: "a3"}
	if err := a.Create(&r).Error; err != nil || r.OrgId != "A" {
		t.Fatalf("create fill: %v %q", err, r.OrgId)
	}
	if err := a.Create(&scopedThing{ID: "a4", OrgId: "B"}).Error; !errors.Is(err, ErrOrgMismatch) {
		t.Fatalf("create other org: %v", err)
	}
	batch := []scopedThing{{ID: "a5"}, {ID: "a6"}}
	if err := a.Create(&batch).Error; err != nil || batch[1].OrgId != "A" {
		t.Fatalf("batch create: %v", err)
	}
	var b scopedThing
	if err := db.WithContext(Background()).Where("id = ?", "b1").First(&b).Error; err != nil || b.Name != "x" {
		t.Fatalf("org B row changed: %+v %v", b, err)
	}
}

func TestAllViewIsReadOnly(t *testing.T) {
	db := testDB(t)
	all := db.WithContext(All(context.Background()))
	var out []scopedThing
	if err := all.Find(&out).Error; err != nil || len(out) != 3 {
		t.Fatalf("all view: %d %v", len(out), err)
	}
	if err := all.Model(&scopedThing{}).Where("id = ?", "a1").Update("name", "z").Error; !errors.Is(err, ErrReadOnly) {
		t.Fatalf("update in all view: %v", err)
	}
	if err := all.Where("id = ?", "a1").Delete(&scopedThing{}).Error; !errors.Is(err, ErrReadOnly) {
		t.Fatalf("delete in all view: %v", err)
	}
	if err := all.Create(&scopedThing{ID: "z", OrgId: "A"}).Error; !errors.Is(err, ErrReadOnly) {
		t.Fatalf("create in all view: %v", err)
	}
}

func TestSystemCreateRequiresOrg(t *testing.T) {
	db := testDB(t)
	sys := db.WithContext(Background())
	if err := sys.Create(&scopedThing{ID: "s1"}).Error; !errors.Is(err, ErrNoOrg) {
		t.Fatalf("system create without org_id: %v", err)
	}
	if err := sys.Create(&scopedThing{ID: "s2", OrgId: "B"}).Error; err != nil {
		t.Fatal(err)
	}
}

// 删除的参数只用来确定表（Delete(Model{}) 不可寻址、org_id 为空）；Updates(struct) 不带 org_id 时不改组织
func TestDeleteAndPartialUpdate(t *testing.T) {
	db := testDB(t)
	a := db.WithContext(WithOrg(context.Background(), "A"))
	if res := a.Where("id = ?", "b1").Delete(scopedThing{}); res.Error != nil || res.RowsAffected != 0 {
		t.Fatalf("delete by value, other org: %v %d", res.Error, res.RowsAffected)
	}
	if res := a.Where("id = ?", "a2").Delete(scopedThing{}); res.Error != nil || res.RowsAffected != 1 {
		t.Fatalf("delete by value, own org: %v %d", res.Error, res.RowsAffected)
	}
	if res := a.Model(&scopedThing{}).Where("id = ?", "a1").Updates(scopedThing{Name: "renamed"}); res.Error != nil || res.RowsAffected != 1 {
		t.Fatalf("partial update: %v %d", res.Error, res.RowsAffected)
	}
	var r scopedThing
	if err := a.Where("id = ?", "a1").First(&r).Error; err != nil || r.Name != "renamed" || r.OrgId != "A" {
		t.Fatalf("after update: %+v %v", r, err)
	}
	// 原始 SQL 不经过插件（调用方必须自己加 org_id 条件）
	var n int64
	if err := a.Raw("select count(*) from scoped_things").Scan(&n).Error; err != nil || n != 2 {
		t.Fatalf("raw sql: %d %v", n, err)
	}
}
