// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

// Package orgctx 多组织的数据作用域：请求所在组织放在 context.Context 中，
// gorm 插件（plugin.go）据此给按组织隔离的表自动加 org_id 条件。
//
// 三种作用域：
//   - WithOrg：限定在一个组织内（请求、按对象所属组织执行的后台任务）
//   - All：跨组织只读（系统管理员/审计员的「全部组织」视图），写入一律拒绝
//   - System：显式不过滤（启动迁移、全局后台任务、系统级接口），新建时必须自己给出 org_id
//
// 上下文里没有任何作用域时，对隔离表的读写一律失败（ErrNoOrg），不会默认放行。
package orgctx

import "context"

// DefaultOrgID 默认组织的固定 ID
const DefaultOrgID = "default"

// AllOrgs 请求头 X-Org-Id 取该值表示「全部组织」视图
const AllOrgs = "all"

type ctxKey struct{}

type scope struct {
	org    string
	all    bool
	system bool
}

// WithOrg 限定到组织 orgId。orgId 为空时等价于没有作用域（之后的隔离表读写会失败）
func WithOrg(ctx context.Context, orgId string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if orgId == "" {
		return context.WithValue(ctx, ctxKey{}, scope{})
	}
	return context.WithValue(ctx, ctxKey{}, scope{org: orgId})
}

// All 跨组织只读视图
func All(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, ctxKey{}, scope{all: true})
}

// System 显式不按组织过滤。只用于后台任务、启动迁移和系统级接口
func System(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, ctxKey{}, scope{system: true})
}

// Background 等价于 System(context.Background())，后台任务的简写
func Background() context.Context {
	return System(context.Background())
}

func get(ctx context.Context) (scope, bool) {
	if ctx == nil {
		return scope{}, false
	}
	s, ok := ctx.Value(ctxKey{}).(scope)
	return s, ok
}

// OrgID 当前组织；全部组织、系统作用域或没有作用域时为空
func OrgID(ctx context.Context) string {
	s, _ := get(ctx)
	return s.org
}

// IsAll 是否为跨组织只读视图
func IsAll(ctx context.Context) bool {
	s, _ := get(ctx)
	return s.all
}

// IsSystem 是否为显式的系统作用域
func IsSystem(ctx context.Context) bool {
	s, _ := get(ctx)
	return s.system
}

// Detach 把 ctx 的作用域复制到一个新的、不会被取消的上下文中，供请求结束后仍在运行的 goroutine 使用
func Detach(ctx context.Context) context.Context {
	s, ok := get(ctx)
	if !ok {
		return context.Background()
	}
	return context.WithValue(context.Background(), ctxKey{}, s)
}

// Same 两个作用域相同
func Same(a, b context.Context) bool {
	sa, _ := get(a)
	sb, _ := get(b)
	return sa == sb
}
