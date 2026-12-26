// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"next-terminal/server/common/nt"
	"next-terminal/server/env"

	"gorm.io/gorm"
)

type baseService struct {
}

// TxContext 在 ctx 上挂接事务 db，保留 ctx 中的组织作用域（docs/MULTI_ORG.md）
func (service baseService) TxContext(ctx context.Context, db *gorm.DB) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, nt.DB, db)
}

func (service baseService) inTransaction(ctx context.Context) bool {
	_, ok := ctx.Value(nt.DB).(*gorm.DB)
	return ok
}

func (service baseService) Transaction(ctx context.Context, f func(ctx context.Context) error) error {
	if !service.inTransaction(ctx) {
		return env.GetDB().Transaction(func(tx *gorm.DB) error {
			return f(service.TxContext(ctx, tx))
		})
	}
	return f(ctx)
}
