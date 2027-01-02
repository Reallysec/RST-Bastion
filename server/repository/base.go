// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"

	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/config"
	"next-terminal/server/env"

	"gorm.io/gorm"
)

type baseRepository struct {
}

func (b *baseRepository) GetDB(c context.Context) *gorm.DB {
	if c == nil {
		c = context.Background()
	}
	// 上下文进入 gorm，组织作用域插件据此按组织过滤（docs/MULTI_ORG.md）
	db, ok := c.Value(nt.DB).(*gorm.DB)
	if !ok {
		return env.GetDB().WithContext(c)
	}
	return db.WithContext(c)
}

// localDate 返回取时间列“本地日期”的 SQL 表达式（column 必须是代码中的常量列名）。
// SQLite 中时间以带时区的文本保存（如 2026-11-08 01:00:00+08:00），date() 会先换算成 UTC，
// 本地 0~8 点的数据会被算到前一天；直接截取前 10 位才是本地日期。MySQL 保存的是本地时间，用 date()。
func localDate(column string) string {
	if config.GlobalCfg.DB == "sqlite" {
		return "substr(" + column + ", 1, 10)"
	}
	return "date(" + column + ")"
}

// ExactMatch 返回区分大小写的相等条件（column 必须是代码中的常量列名）。
// MySQL 默认的排序规则不区分大小写和重音，外部身份的 ID 只差大小写时是两个人
func ExactMatch(column string) string {
	if config.GlobalCfg.DB == "mysql" {
		return column + " = ? collate utf8mb4_bin"
	}
	return column + " = ?"
}

// ExistAllInOrg ids 是否都是 ctx 所在组织中 table 表的行（table 必须是代码中的常量隔离表名）。
// 作用域插件按 ctx 过滤，其他组织的 ID 不计数
func ExistAllInOrg(c context.Context, table string, ids []string) (bool, error) {
	uniq := map[string]bool{}
	for _, id := range ids {
		if id != "" {
			uniq[id] = true
		}
	}
	if len(uniq) == 0 {
		return true, nil
	}
	keys := make([]string, 0, len(uniq))
	for k := range uniq {
		keys = append(keys, k)
	}
	var n int64
	err := new(baseRepository).GetDB(c).Table(table).Where("id in ?", keys).Count(&n).Error
	return n == int64(len(keys)), err
}

// orgFilter 原始 SQL 的组织条件：作用域插件不处理原始 SQL，作用于隔离表的原始 SQL 必须拼上它。
// column 必须是代码中的常量列名（如 s.org_id）
func orgFilter(c context.Context, column string) (string, []interface{}, error) {
	if orgctx.IsSystem(c) || orgctx.IsAll(c) {
		return "", nil, nil
	}
	if org := orgctx.OrgID(c); org != "" {
		return " and " + column + " = ?", []interface{}{org}, nil
	}
	return "", nil, orgctx.ErrNoOrg
}
