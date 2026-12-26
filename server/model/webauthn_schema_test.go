// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import (
	"sync"
	"testing"

	"gorm.io/gorm/schema"
)

// 新表的主键、索引必须被 gorm 识别（标签用分号分隔；逗号分隔的写法会被忽略）
func TestWebauthnCredentialSchema(t *testing.T) {
	s, err := schema.Parse(&WebauthnCredential{}, &sync.Map{}, schema.NamingStrategy{})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.PrimaryFields) != 1 || s.PrimaryFields[0].DBName != "id" {
		t.Fatalf("primary key %v", s.PrimaryFields)
	}
	idx := s.ParseIndexes()
	var userIdx, credUnique bool
	for _, i := range idx {
		for _, f := range i.Fields {
			switch f.DBName {
			case "user_id":
				userIdx = true
			case "credential_id":
				credUnique = i.Class == "UNIQUE"
			}
		}
	}
	if !userIdx || !credUnique {
		t.Fatalf("indexes %+v", idx)
	}
}
