// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"

	"next-terminal/server/common/orgctx"
	"next-terminal/server/env"

	"gorm.io/gorm"
)

// tctx 测试默认在默认组织内读写（按组织隔离的表没有组织上下文时会被作用域插件拒绝）
var tctx = orgctx.WithOrg(context.Background(), orgctx.DefaultOrgID)

// tdb 测试中直接操作数据库：默认组织作用域
func tdb() *gorm.DB {
	return env.GetDB().WithContext(tctx)
}
