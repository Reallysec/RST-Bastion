// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import (
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

// 新增的表要有主键和索引：gorm 不认 "primary_key,type:..." 这种逗号写法，写错时建出的表没有主键、索引
func TestTicketTablesSchema(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file::memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	tables := []interface{}{&Ticket{}, &TicketApprover{}, &ApprovalRule{}, &Notification{}}
	if err := db.AutoMigrate(tables...); err != nil {
		t.Fatal(err)
	}
	indexes := map[interface{}][]string{
		&Ticket{}:         {"Type", "Status", "Applicant", "SessionId", "Created"},
		&TicketApprover{}: {"TicketId", "UserId"},
		&ApprovalRule{}:   {"Type"},
		&Notification{}:   {"UserId", "Read", "Created"},
	}
	m := db.Migrator()
	for _, tb := range tables {
		types, err := m.ColumnTypes(tb)
		if err != nil {
			t.Fatal(err)
		}
		hasPK := false
		for _, c := range types {
			if c.Name() == "id" {
				pk, _ := c.PrimaryKey()
				hasPK = pk
				if n, ok := c.Length(); !ok || n != 36 {
					t.Errorf("%T id type = %s(%d)", tb, c.DatabaseTypeName(), n)
				}
			}
		}
		if !hasPK {
			t.Errorf("%T has no primary key", tb)
		}
		for _, f := range indexes[tb] {
			if !m.HasIndex(tb, f) {
				t.Errorf("%T missing index on %s", tb, f)
			}
		}
	}
}
