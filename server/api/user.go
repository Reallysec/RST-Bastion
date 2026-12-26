// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"encoding/json"
	"errors"
	"next-terminal/server/common"
	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"slices"
	"strconv"
	"strings"

	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/labstack/echo/v4"
)

type UserApi struct{}

func (userApi UserApi) CreateEndpoint(c echo.Context) (err error) {
	var item model.User
	if err := c.Bind(&item); err != nil {
		return err
	}
	if msg := roleEscalation(c, "", item.Roles); msg != "" {
		return Fail(c, -1, msg)
	}

	policy := service.PasswordPolicyService.Load()
	if err := policy.Validate(item.Password); err != nil {
		return Fail(c, -1, err.Error())
	}
	item.MustChangePassword = policy.ForceChange
	if item.Phone, err = service.NormalizePhone(item.Phone); err != nil {
		return Fail(c, -1, err.Error())
	}

	id, err := service.UserService.CreateUser(Ctx(c), item)
	if err != nil {
		return err
	}
	// CreateUser 按值传参，生成的 ID 要显式带回来，否则返回给前端的 id 为空
	item.ID = id

	// 原实现把请求里的明文密码原样回显
	item.Password = ""
	return Success(c, item)
}

func (userApi UserApi) PagingEndpoint(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	username := c.QueryParam("username")
	nickname := c.QueryParam("nickname")
	mail := c.QueryParam("mail")

	order := c.QueryParam("order")
	field := c.QueryParam("field")
	online := c.QueryParam("online")

	items, total, err := repository.UserRepository.Find(Ctx(c), pageIndex, pageSize, username, nickname, mail, online, "", order, field)
	if err != nil {
		return err
	}

	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}

func (userApi UserApi) UpdateEndpoint(c echo.Context) error {
	id := c.Param("id")

	if targetDenied(c, []string{id}) {
		return Fail(c, -1, "不能修改超级管理员或权限超出你角色范围的用户")
	}
	// 手机号单独处理：提交了 phone（含空值）才修改，空值表示清除
	var body struct {
		model.User
		Phone *string `json:"phone"`
	}
	if err := c.Bind(&body); err != nil {
		return err
	}
	item := body.User
	if msg := roleEscalation(c, id, item.Roles); msg != "" {
		return Fail(c, -1, msg)
	}
	var phone string
	if body.Phone != nil {
		var err error
		if phone, err = service.NormalizePhone(*body.Phone); err != nil {
			return Fail(c, -1, err.Error())
		}
	}

	account, _ := GetCurrentAccount(c)
	if err := service.UserService.UpdateUser(id, item, service.OrgService.HasSystemRole(account.ID)); err != nil {
		return err
	}
	if body.Phone != nil {
		before, _ := repository.UserRepository.FindById(Ctx(c), id)
		if err := service.SetUserPhone(id, phone); err != nil {
			return err
		}
		if before.Phone != phone {
			recordPhoneChange(c, before, phone)
		}
	}

	return Success(c, nil)
}

func (userApi UserApi) UpdateStatusEndpoint(c echo.Context) error {
	id := c.Param("id")
	status := c.QueryParam("status")
	if status != nt.StatusEnabled && status != nt.StatusDisabled {
		return Fail(c, -1, "无效的状态")
	}
	account, _ := GetCurrentAccount(c)
	if account.ID == id {
		return Fail(c, -1, "不能操作自身账户")
	}
	if targetDenied(c, []string{id}) {
		return Fail(c, -1, "不能操作超级管理员或权限超出你角色范围的用户")
	}

	if err := service.UserService.UpdateStatusById(id, status); err != nil {
		return err
	}

	return Success(c, nil)
}

func (userApi UserApi) DeleteEndpoint(c echo.Context) error {
	ids := c.Param("id")
	account, found := GetCurrentAccount(c)
	if !found {
		return Fail(c, -1, "获取当前登录账户失败")
	}
	split := strings.Split(ids, ",")
	if targetDenied(c, split) {
		return Fail(c, -1, "不能删除超级管理员或权限超出你角色范围的用户")
	}
	for i := range split {
		userId := split[i]
		if account.ID == userId {
			return Fail(c, -1, "不允许删除自身账户")
		}
		if err := service.UserService.DeleteUserById(userId); err != nil {
			return err
		}
	}

	return Success(c, nil)
}

func (userApi UserApi) GetEndpoint(c echo.Context) error {
	id := c.Param("id")
	if !userVisible(c, id) {
		return Fail(c, 404, "用户不存在")
	}

	item, err := service.UserService.FindById(id)
	if err != nil {
		return err
	}
	// 不返回密码哈希
	item.Password = ""

	return Success(c, item)
}

func (userApi UserApi) ChangePasswordEndpoint(c echo.Context) error {
	id := c.Param("id")
	password := c.FormValue("password")
	ids := strings.Split(id, ",")
	operator, _ := GetCurrentAccount(c)
	// 改密日志：每个目标用户一条
	record := func(err error) {
		for _, uid := range ids {
			name := uid
			if u, e := repository.UserRepository.FindById(Ctx(c), uid); e == nil {
				name = u.Username
			}
			service.PasswordChangeLogService.Record(Ctx(c), service.PasswordChange{
				Category: model.PasswordLogCategoryUser, Action: model.PasswordLogAdminReset, TargetId: uid, TargetName: name,
				Fields: []string{"password"}, Operator: operator, ClientIP: c.RealIP(), Err: err,
			})
		}
	}
	if err := service.PasswordPolicyService.Load().Validate(password); err != nil {
		record(err)
		return Fail(c, -1, err.Error())
	}
	if targetDenied(c, ids) {
		const msg = "不能修改超级管理员或权限超出你角色范围的用户的密码"
		record(errors.New(msg))
		return Fail(c, -1, msg)
	}
	if err := service.UserService.ChangePassword(ids, password); err != nil {
		record(err)
		return err
	}
	record(nil)

	return Success(c, "")
}

func (userApi UserApi) ResetTotpEndpoint(c echo.Context) error {
	id := c.Param("id")
	ids := strings.Split(id, ",")
	if targetDenied(c, ids) {
		return Fail(c, -1, "不能重置超级管理员或权限超出你角色范围的用户的双因素认证")
	}
	if err := service.UserService.ResetTotp(ids); err != nil {
		return err
	}

	return Success(c, "")
}

func (userApi UserApi) AllEndpoint(c echo.Context) error {
	users, err := repository.UserRepository.FindAll(Ctx(c))
	if err != nil {
		return err
	}
	// 组织内只列出本组织成员（docs/MULTI_ORG.md）
	if org := orgctx.OrgID(Ctx(c)); org != "" {
		members, err := repository.OrgMemberRepository.FindUserIdsByOrgId(Ctx(c), org)
		if err != nil {
			return err
		}
		users = slices.DeleteFunc(users, func(u model.User) bool { return !slices.Contains(members, u.ID) })
	}
	items := make([]maps.Map, len(users))
	for i, user := range users {
		items[i] = maps.Map{
			"id":       user.ID,
			"nickname": user.Nickname,
		}
	}
	return Success(c, items)
}

// targetDenied 非超级管理员不能修改、停用、删除超级管理员，也不能重置其密码或双因素；
// 对其他用户，只能操作角色不超出自己角色范围的用户（否则可以重置一位权限更大的管理员的密码后登录接管）
func targetDenied(c echo.Context, ids []string) bool {
	account, _ := GetCurrentAccount(c)
	// 多组织：非系统级管理员只能管理只属于当前组织的用户
	for _, id := range ids {
		if !service.OrgService.CanManageUser(Ctx(c), account.ID, id) {
			return true
		}
	}
	if service.UserService.IsSuperAdmin(account.ID) {
		return false
	}
	// 目标用户的权限不能超出操作人：比较菜单而不是系统级角色（组织内的角色分配不在系统级角色里）。
	// 操作人按当前组织的有效菜单；目标按其在所有组织的角色分配合计，避免借此影响其他组织的管理员
	owned := service.RoleService.EffectiveMenus(Ctx(c), account.ID)
	for _, id := range ids {
		if service.UserService.IsSuperAdmin(id) {
			return true
		}
		menus, err := service.RoleService.AllAssignedMenus(id)
		if err != nil {
			return true
		}
		for m := range menus {
			if !owned[m] {
				return true
			}
		}
	}
	return false
}

// roleEscalation 非超级管理员只能授予自己拥有的角色，且不能修改自己的角色。
// 原实现中只有「用户-编辑」权限的管理员可以给自己加上系统管理员角色。
func roleEscalation(c echo.Context, targetId string, roles []string) string {
	account, _ := GetCurrentAccount(c)
	// 用户接口的角色是系统级角色，只有系统级用户能分配；组织角色通过 /org-members 分配
	if len(roles) > 0 && !service.OrgService.HasSystemRole(account.ID) {
		return "只有系统级管理员可以分配系统角色，组织角色请在组织成员中分配"
	}
	if service.UserService.IsSuperAdmin(account.ID) {
		return ""
	}
	mine, err := service.RoleService.GetRolesByUserId(account.ID)
	if err != nil {
		return "读取当前账户角色失败"
	}
	owned := make(map[string]bool, len(mine))
	for _, r := range mine {
		owned[r] = true
	}
	for _, r := range roles {
		if !owned[r] {
			return "不能授予自己没有的角色"
		}
	}
	if targetId == account.ID && len(roles) != len(owned) {
		return "不能修改自己的角色"
	}
	return ""
}

// recordPhoneChange 管理员修改用户手机号单独记一条操作日志：手机号可用于接收短信验证码，属于认证因素的变更
func recordPhoneChange(c echo.Context, target model.User, phone string) {
	account, ok := GetCurrentAccount(c)
	if !ok || account == nil {
		return
	}
	show := func(p string) string {
		if p == "" {
			return "（无）"
		}
		return service.MaskPhone(p)
	}
	params, _ := json.Marshal(map[string]string{"user": target.Username, "phone": show(target.Phone) + " → " + show(phone)})
	service.OperationLogService.Record(&model.OperationLog{
		ID: utils.UUID(), OrgId: orgctx.OrgID(Ctx(c)), UserId: account.ID, Username: account.Username, Nickname: account.Nickname, ClientIP: c.RealIP(),
		Method: c.Request().Method, Path: c.Path(), URI: c.Request().URL.Path, Action: "用户管理 / 修改手机号",
		Params: string(params), Success: true, Created: common.NowJsonTime(),
	})
}

// userVisible 组织内只能查看本组织成员；系统级用户可以查看任何用户
func userVisible(c echo.Context, id string) bool {
	account, _ := GetCurrentAccount(c)
	if service.OrgService.HasSystemRole(account.ID) {
		return true
	}
	return service.OrgService.IsMember(orgctx.OrgID(Ctx(c)), id)
}
