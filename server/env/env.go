// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package env

import "gorm.io/gorm"

var env *Env

type Env struct {
	db *gorm.DB
}

func init() {
	env = &Env{
		db: setupDB(),
	}
}

func GetDB() *gorm.DB {
	return env.db
}
