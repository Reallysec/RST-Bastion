// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import (
	"sync"
	"testing"

	"gorm.io/gorm/schema"
)

// gorm 只认分号分隔的标签：写成 primary_key,type:… 时表没有主键和索引
func TestDbStatementSchema(t *testing.T) {
	s, err := schema.Parse(&DbStatement{}, &sync.Map{}, schema.NamingStrategy{})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.PrimaryFields) != 1 || s.PrimaryFields[0].DBName != "id" || s.PrimaryFields[0].DataType != "varchar(36)" {
		t.Fatalf("主键不对：%+v", s.PrimaryFields)
	}
	idx := map[string]bool{}
	for _, i := range s.ParseIndexes() {
		for _, f := range i.Fields {
			idx[f.DBName] = true
		}
	}
	for _, col := range []string{"session_id", "user_id", "asset_id", "created"} {
		if !idx[col] {
			t.Errorf("%s 没有索引", col)
		}
		if f := s.LookUpField(col); col != "created" && (f == nil || f.DataType != "varchar(36)") {
			t.Errorf("%s 类型不对", col)
		}
	}
}
