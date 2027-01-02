// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"slices"
	"strings"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/env"
	"next-terminal/server/model"
	"next-terminal/server/repository"

	"gorm.io/gorm"
)

// 多组织与组织角色（docs/MULTI_ORG.md）。组织与成员的管理在企业版里（organization_ee.go）；
// 默认组织、作用域解析和迁移留在核心，社区版只使用默认组织

const (
	// RoleSystemAdmin 内置：系统管理员（系统级分配时）
	RoleSystemAdmin = "system-administrator"
	// RoleSystemAuditor 内置：系统审计员（系统级分配时）
	RoleSystemAuditor = "audit-administrator"
	// RoleOrgAdmin 内置：组织管理员
	RoleOrgAdmin = "org-administrator"
	// RoleOrgAuditor 内置：组织审计员
	RoleOrgAuditor = "org-auditor"

	// PropJitDefaultOrg 外部认证源自动建号时加入的组织
	PropJitDefaultOrg = "jit-default-org"

	propOrgMigration = "org-migration"
)

var (
	ErrOrgForbidden   = errors.New("不是该组织的成员")
	ErrOrgAllReadOnly = errors.New("「全部组织」视图只读，请先选择一个组织")
)

// systemOnlyMenuRoots 系统级菜单（及其子菜单）：管理全局数据，组织级角色分配不授予
var systemOnlyMenuRoots = map[string]bool{
	"login-log": true, "storage-log": true, "password-change-log": true,
	"storage": true, "monitoring": true, "security": true, "setting": true,
	"user-login-policy": true, "organization": true,
}

// auditMenus 组织审计员的菜单
var orgAuditMenus = []string{
	"dashboard", "session-audit", "online-session", "online-session-monitor", "online-session-participants",
	"offline-session", "offline-session-playback", "offline-session-command", "offline-session-share-events",
	"offline-session-recording-download", "log-audit", "operation-log", "session-command", "sql-log", "ticket", "ticket-log",
	"compliance-report", "compliance-report-add",
}

// IsSystemOnlyMenu 菜单是否属于系统级菜单
func IsSystemOnlyMenu(id string) bool {
	parents := map[string]string{}
	for _, m := range DefaultMenu {
		parents[m.ID] = m.ParentId
	}
	for i := 0; id != "" && id != "root" && i < 16; i++ {
		if systemOnlyMenuRoots[id] {
			return true
		}
		id = parents[id]
	}
	return false
}

var OrgService = new(orgService)

type orgService struct {
	baseService
}

// multiOrgLicensed 是否开通多组织，由企业版登记；社区版固定为未开通
var multiOrgLicensed = func() bool { return false }

// MultiOrgEnabled 是否开通多组织。未开通（含授权过期）时只有默认组织生效
func MultiOrgEnabled() bool {
	return multiOrgLicensed()
}

// HasSystemRole 超级管理员，或有任何系统级角色分配
func (s orgService) HasSystemRole(userId string) bool {
	return s.hasSystemRole(context.Background(), userId)
}

func (s orgService) hasSystemRole(ctx context.Context, userId string) bool {
	if UserService.IsSuperAdmin(userId) {
		return true
	}
	ok, _ := repository.UserRoleRefRepository.ExistsSystemByUserId(ctx, userId)
	return ok
}

func (s orgService) hasSystemRoleId(userId string, roleIds ...string) bool {
	if UserService.IsSuperAdmin(userId) {
		return true
	}
	refs, _ := repository.UserRoleRefRepository.FindSystemByUserId(context.Background(), userId)
	for _, r := range refs {
		if slices.Contains(roleIds, r.RoleId) {
			return true
		}
	}
	return false
}

// IsSystemAdmin 系统管理员：超级管理员或系统级分配了 system-administrator
func (s orgService) IsSystemAdmin(userId string) bool {
	return s.hasSystemRoleId(userId, RoleSystemAdmin)
}

// CanViewAll 能否使用「全部组织」只读视图：系统管理员、系统审计员
func (s orgService) CanViewAll(userId string) bool {
	return s.hasSystemRoleId(userId, RoleSystemAdmin, RoleSystemAuditor)
}

// IsMember 用户是否为组织成员
func (s orgService) IsMember(orgId, userId string) bool {
	ok, _ := repository.OrgMemberRepository.IsMember(context.Background(), orgId, userId)
	return ok
}

// CanEnter 用户能否进入组织：系统级用户可进入任何组织，其余用户必须是成员
func (s orgService) CanEnter(orgId, userId string) bool {
	if orgId == "" {
		return false
	}
	if !MultiOrgEnabled() {
		return orgId == orgctx.DefaultOrgID
	}
	if s.HasSystemRole(userId) {
		ok, _ := repository.OrganizationRepository.ExistsById(context.Background(), orgId)
		return ok
	}
	return s.IsMember(orgId, userId)
}

// CanActIn 用户能否在组织内被授权、被邀请、审批：组织成员或系统级用户。
// 未开通多组织时只有默认组织，等价于原来的「任何用户」
func (s orgService) CanActIn(orgId, userId string) bool {
	return s.canActIn(context.Background(), orgId, userId)
}

// canActIn 在 ctx 所带的事务内判断。事务里必须用它：另开连接看不到未提交的成员，SQLite 下还会一直等待本事务
func (s orgService) canActIn(ctx context.Context, orgId, userId string) bool {
	if !MultiOrgEnabled() {
		return orgId == orgctx.DefaultOrgID || orgId == ""
	}
	ok, _ := repository.OrgMemberRepository.IsMember(ctx, orgId, userId)
	return ok || s.hasSystemRole(ctx, userId)
}

// DefaultOrgOf 用户的默认组织：用户设置 → 第一个成员组织 → 默认组织（系统级用户）。没有可用组织时为空
func (s orgService) DefaultOrgOf(user *model.User) string {
	if !MultiOrgEnabled() {
		return orgctx.DefaultOrgID
	}
	if user.DefaultOrgId != "" && s.CanEnter(user.DefaultOrgId, user.ID) {
		return user.DefaultOrgId
	}
	ids, _ := repository.OrgMemberRepository.FindOrgIdsByUserId(context.Background(), user.ID)
	if len(ids) > 0 {
		return ids[0]
	}
	if s.HasSystemRole(user.ID) {
		return orgctx.DefaultOrgID
	}
	return ""
}

// Resolve 按请求选择当前组织（docs/MULTI_ORG.md 3.1）。返回的 orgId 为空且 all 为 false 表示用户没有可用组织
func (s orgService) Resolve(user *model.User, requested, method string) (orgId string, all bool, err error) {
	// 未开通（或授权过期）：固定为默认组织，忽略请求头
	if !MultiOrgEnabled() {
		return orgctx.DefaultOrgID, false, nil
	}
	requested = strings.TrimSpace(requested)
	if requested == orgctx.AllOrgs {
		if !s.CanViewAll(user.ID) {
			return "", false, ErrOrgForbidden
		}
		if method != "GET" && method != "HEAD" {
			return "", false, ErrOrgAllReadOnly
		}
		return "", true, nil
	}
	if requested == "" {
		return s.DefaultOrgOf(user), false, nil
	}
	if !s.CanEnter(requested, user.ID) {
		return "", false, ErrOrgForbidden
	}
	return requested, false, nil
}

// Context 把组织作用域放进 ctx：all 为跨组织只读视图
func (s orgService) Context(ctx context.Context, orgId string, all bool) context.Context {
	if all {
		return orgctx.All(ctx)
	}
	return orgctx.WithOrg(ctx, orgId)
}

// OrgsFor 用户可以切换到的组织
func (s orgService) OrgsFor(user *model.User) ([]model.Organization, error) {
	ctx := context.Background()
	if !MultiOrgEnabled() {
		return repository.OrganizationRepository.FindByIds(ctx, []string{orgctx.DefaultOrgID})
	}
	if s.HasSystemRole(user.ID) {
		return repository.OrganizationRepository.FindAll(ctx)
	}
	ids, err := repository.OrgMemberRepository.FindOrgIdsByUserId(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	return repository.OrganizationRepository.FindByIds(ctx, ids)
}

// JoinOnCreate 新用户加入组织：orgId 为空时按是否开通多组织决定（未开通加入默认组织）
func (s orgService) JoinOnCreate(ctx context.Context, userId, orgId string) error {
	if orgId == "" || !MultiOrgEnabled() {
		orgId = orgctx.DefaultOrgID
	}
	return repository.OrgMemberRepository.Add(ctx, &model.OrgMember{OrgId: orgId, UserId: userId, Created: common.NowJsonTime()})
}

// JitOrg 外部认证源自动建号时加入的组织
func (s orgService) JitOrg() string {
	if !MultiOrgEnabled() {
		return orgctx.DefaultOrgID
	}
	id := strings.TrimSpace(PropertyService.String(PropJitDefaultOrg, ""))
	if id == "" {
		return orgctx.DefaultOrgID
	}
	if ok, _ := repository.OrganizationRepository.ExistsById(context.Background(), id); !ok {
		return orgctx.DefaultOrgID
	}
	return id
}

// ---- 迁移 ----

// Migrate 启动时执行，幂等（docs/MULTI_ORG.md 第 7 节）
func (s orgService) Migrate() error {
	db := env.GetDB()
	ctx := context.Background()
	if ok, err := repository.OrganizationRepository.ExistsById(ctx, orgctx.DefaultOrgID); err != nil {
		return err
	} else if !ok {
		if err := repository.OrganizationRepository.Create(ctx, &model.Organization{ID: orgctx.DefaultOrgID, Name: "默认组织", Created: common.NowJsonTime()}); err != nil {
			return err
		}
	}
	// 原 tenants 表（没有隔离作用）按原 ID 复制为组织
	if db.Migrator().HasTable("tenants") {
		type tenant struct {
			ID      string
			Name    string
			Created common.JsonTime
		}
		var ts []tenant
		if err := db.Table("tenants").Find(&ts).Error; err == nil {
			for _, t := range ts {
				if t.ID == "" {
					continue
				}
				if ok, _ := repository.OrganizationRepository.ExistsById(ctx, t.ID); ok {
					continue
				}
				name := t.Name
				if dup, _ := repository.OrganizationRepository.ExistsByName(ctx, name, ""); dup || name == "" {
					name = name + "-" + t.ID[:min(8, len(t.ID))]
				}
				if err := repository.OrganizationRepository.Create(ctx, &model.Organization{ID: t.ID, Name: name, Created: t.Created}); err != nil {
					return err
				}
			}
		}
	}
	// 每次启动：没有组织的行归入默认组织
	for _, t := range model.OrgScopedTables {
		if err := db.Exec("update "+t+" set org_id = ? where org_id = '' or org_id is null", orgctx.DefaultOrgID).Error; err != nil {
			return err
		}
	}
	for _, t := range []string{"roles", "users_roles_ref"} {
		if err := db.Exec("update " + t + " set org_id = '' where org_id is null").Error; err != nil {
			return err
		}
	}
	// 只执行一次：所有用户加入默认组织
	done, err := repository.PropertyRepository.FindByName(ctx, propOrgMigration)
	if err == nil && done.Value == "1" {
		return nil
	}
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	var userIds []string
	if err := db.Model(&model.User{}).Pluck("id", &userIds).Error; err != nil {
		return err
	}
	return s.Transaction(ctx, func(ctx context.Context) error {
		for _, uid := range userIds {
			if err := repository.OrgMemberRepository.Add(ctx, &model.OrgMember{OrgId: orgctx.DefaultOrgID, UserId: uid, Created: common.NowJsonTime()}); err != nil {
				return err
			}
		}
		tx := ctx.Value(nt.DB).(*gorm.DB)
		if err := tx.Exec("update users set default_org_id = ? where default_org_id = '' or default_org_id is null", orgctx.DefaultOrgID).Error; err != nil {
			return err
		}
		if done.Name == "" {
			return repository.PropertyRepository.Create(ctx, &model.Property{Name: propOrgMigration, Value: "1"})
		}
		return repository.PropertyRepository.UpdateByName(ctx, &model.Property{Name: propOrgMigration, Value: "1"}, propOrgMigration)
	})
}

// CanManageUser 操作人能否修改、停用、删除、重置全局用户 target：系统级用户可以；
// 其余管理员只能管理「只属于当前组织、没有系统级角色」的用户，避免一个组织的管理员影响其他组织的用户
func (s orgService) CanManageUser(ctx context.Context, actorId, targetId string) bool {
	// 提交的 ID 必须与数据库里的完全相同，否则后面按 ID 比较的判断都不可靠（见 UserRepository.FindById）
	if _, err := repository.UserRepository.FindById(context.Background(), targetId); err != nil {
		return false
	}
	if s.HasSystemRole(actorId) {
		return true
	}
	if UserService.IsSuperAdmin(targetId) || s.HasSystemRole(targetId) {
		return false
	}
	org := orgctx.OrgID(ctx)
	if org == "" {
		return false
	}
	ids, err := repository.OrgMemberRepository.FindOrgIdsByUserId(context.Background(), targetId)
	if err != nil {
		return false
	}
	return len(ids) == 1 && ids[0] == org
}
