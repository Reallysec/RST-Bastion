// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package orgctx

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/schema"
)

var (
	// ErrNoOrg 上下文里没有组织作用域，或系统作用域新建时没有给出 org_id
	ErrNoOrg = errors.New("org scope missing")
	// ErrReadOnly 全部组织视图只读
	ErrReadOnly = errors.New("all-organization view is read-only")
	// ErrOrgMismatch 写入的 org_id 与当前组织不一致
	ErrOrgMismatch = errors.New("org_id does not match current organization")
)

// Column 隔离表的组织列
const Column = "org_id"

var (
	mu     sync.RWMutex
	tables = map[string]bool{}
)

// RegisterTables 登记按组织隔离的表（表中必须有 org_id 列）
func RegisterTables(names ...string) {
	mu.Lock()
	defer mu.Unlock()
	for _, n := range names {
		tables[n] = true
	}
}

// Tables 已登记的隔离表
func Tables() []string {
	mu.RLock()
	defer mu.RUnlock()
	var out []string
	for t := range tables {
		out = append(out, t)
	}
	return out
}

// IsScoped 表是否按组织隔离
func IsScoped(table string) bool {
	mu.RLock()
	defer mu.RUnlock()
	return tables[table]
}

// Register 在 db 上注册作用域插件
func Register(db *gorm.DB) error {
	cb := db.Callback()
	if err := cb.Query().Before("gorm:query").Register("orgctx:query", readScope); err != nil {
		return err
	}
	if err := cb.Row().Before("gorm:row").Register("orgctx:row", readScope); err != nil {
		return err
	}
	if err := cb.Update().Before("gorm:update").Register("orgctx:update", updateScope); err != nil {
		return err
	}
	if err := cb.Delete().Before("gorm:delete").Register("orgctx:delete", deleteScope); err != nil {
		return err
	}
	return cb.Create().Before("gorm:create").Register("orgctx:create", createScope)
}

// tableOf 返回语句的基础表名与在 SQL 中引用它的名字（别名或表名）
func tableOf(stmt *gorm.Statement) (base, ref string) {
	if stmt.TableExpr != nil {
		fields := strings.Fields(stmt.TableExpr.SQL)
		if len(fields) > 0 {
			base = strings.Trim(fields[0], "`\"")
		}
		ref = stmt.Table
		if ref == "" {
			ref = base
		}
		return
	}
	if stmt.Table != "" {
		return stmt.Table, stmt.Table
	}
	if stmt.Schema != nil {
		return stmt.Schema.Table, stmt.Schema.Table
	}
	return "", ""
}

func scopedStmt(db *gorm.DB) (ref string, s scope, ok bool) {
	stmt := db.Statement
	// 原始 SQL 已经拼好，无法追加条件；作用于隔离表的原始 SQL 须自行带 org_id（见 docs/MULTI_ORG.md）
	if stmt.SQL.Len() > 0 {
		return "", scope{}, false
	}
	base, ref := tableOf(stmt)
	if base == "" || !IsScoped(base) {
		return "", scope{}, false
	}
	s, _ = get(stmt.Context)
	return ref, s, true
}

func addOrgWhere(stmt *gorm.Statement, ref, org string) {
	eq := clause.Eq{Column: clause.Column{Table: ref, Name: Column}, Value: org}
	if c, ok := stmt.Clauses["WHERE"]; ok {
		if w, ok := c.Expression.(clause.Where); ok && len(w.Exprs) > 0 {
			// 原条件整体加括号再 AND，避免 a OR b AND org 的优先级问题
			w.Exprs = []clause.Expression{clause.AndConditions{Exprs: w.Exprs}, eq}
			c.Expression = w
			stmt.Clauses["WHERE"] = c
			return
		}
	}
	stmt.AddClause(clause.Where{Exprs: []clause.Expression{eq}})
}

func readScope(db *gorm.DB) {
	if db.Error != nil {
		return
	}
	ref, s, ok := scopedStmt(db)
	if !ok {
		return
	}
	switch {
	case s.system, s.all:
		return
	case s.org != "":
		addOrgWhere(db.Statement, ref, s.org)
	default:
		_ = db.AddError(ErrNoOrg)
	}
}

func updateScope(db *gorm.DB) { writeScope(db, true) }

// deleteScope 删除只追加条件：Delete(&Model{}) 的参数只用来确定表，不检查其中的 org_id
func deleteScope(db *gorm.DB) { writeScope(db, false) }

func writeScope(db *gorm.DB, update bool) {
	if db.Error != nil {
		return
	}
	ref, s, ok := scopedStmt(db)
	if !ok {
		return
	}
	switch {
	case s.system:
		return
	case s.all:
		_ = db.AddError(ErrReadOnly)
	case s.org != "":
		if !update {
			addOrgWhere(db.Statement, ref, s.org)
			return
		}
		if err := checkUpdateDest(db.Statement, s.org); err != nil {
			_ = db.AddError(err)
			return
		}
		addOrgWhere(db.Statement, ref, s.org)
	default:
		_ = db.AddError(ErrNoOrg)
	}
}

// checkUpdateDest 更新不能把行移到其他组织；整行保存（Save）时 org_id 为空则补上当前组织
func checkUpdateDest(stmt *gorm.Statement, org string) error {
	switch d := stmt.Dest.(type) {
	case map[string]interface{}:
		for _, k := range []string{Column, "OrgId"} {
			if v, ok := d[k]; ok && v != org {
				return ErrOrgMismatch
			}
		}
		return nil
	case map[string]string:
		for _, k := range []string{Column, "OrgId"} {
			if v, ok := d[k]; ok && v != org {
				return ErrOrgMismatch
			}
		}
		return nil
	}
	if stmt.Schema == nil || stmt.Dest == nil {
		return nil
	}
	field := stmt.Schema.LookUpField(Column)
	if field == nil {
		return nil
	}
	rv := reflect.Indirect(reflect.ValueOf(stmt.Dest))
	if rv.Kind() != reflect.Struct || rv.Type() != stmt.Schema.ModelType {
		return nil
	}
	v, zero := field.ValueOf(stmt.Context, rv)
	if zero {
		// Updates(struct) 忽略零值字段，不会改动 org_id；整行保存（Save）传的是指针，补上当前组织
		if rv.CanAddr() {
			return field.Set(stmt.Context, rv, org)
		}
		return nil
	}
	if v != org {
		return ErrOrgMismatch
	}
	return nil
}

func fillOrg(ctx context.Context, field *schema.Field, rv reflect.Value, org string) error {
	v, zero := field.ValueOf(ctx, rv)
	if zero {
		if !rv.CanAddr() {
			return ErrNoOrg
		}
		return field.Set(ctx, rv, org)
	}
	if v != org {
		return ErrOrgMismatch
	}
	return nil
}

func createScope(db *gorm.DB) {
	if db.Error != nil {
		return
	}
	_, s, ok := scopedStmt(db)
	if !ok {
		return
	}
	if s.all {
		_ = db.AddError(ErrReadOnly)
		return
	}
	if !s.system && s.org == "" {
		_ = db.AddError(ErrNoOrg)
		return
	}
	stmt := db.Statement
	if m, ok := stmt.Dest.(map[string]interface{}); ok {
		v, _ := m[Column].(string)
		switch {
		case v == "" && s.system:
			_ = db.AddError(ErrNoOrg)
		case v == "":
			m[Column] = s.org
		case !s.system && v != s.org:
			_ = db.AddError(ErrOrgMismatch)
		}
		return
	}
	if stmt.Schema == nil {
		_ = db.AddError(ErrNoOrg)
		return
	}
	field := stmt.Schema.LookUpField(Column)
	if field == nil {
		_ = db.AddError(ErrNoOrg)
		return
	}
	check := func(rv reflect.Value) error {
		rv = reflect.Indirect(rv)
		if s.system {
			if v, zero := field.ValueOf(stmt.Context, rv); zero || v == "" {
				return ErrNoOrg
			}
			return nil
		}
		return fillOrg(stmt.Context, field, rv, s.org)
	}
	rv := stmt.ReflectValue
	switch rv.Kind() {
	case reflect.Slice, reflect.Array:
		for i := 0; i < rv.Len(); i++ {
			if err := check(rv.Index(i)); err != nil {
				_ = db.AddError(err)
				return
			}
		}
	case reflect.Struct:
		if err := check(rv); err != nil {
			_ = db.AddError(err)
		}
	default:
		_ = db.AddError(ErrNoOrg)
	}
}
