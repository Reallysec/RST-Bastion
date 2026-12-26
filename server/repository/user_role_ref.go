// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"

	"next-terminal/server/model"
)

var UserRoleRefRepository = new(userRoleRefRepository)

type userRoleRefRepository struct {
	baseRepository
}

func (r userRoleRefRepository) Create(c context.Context, m *model.UserRoleRef) error {
	return r.GetDB(c).Create(m).Error
}

func (r userRoleRefRepository) DeleteByUserId(c context.Context, userId string) error {
	return r.GetDB(c).Where("user_id = ?", userId).Delete(model.UserRoleRef{}).Error
}

func (r userRoleRefRepository) FindByUserId(c context.Context, userId string) (items []model.UserRoleRef, err error) {
	err = r.GetDB(c).Where("user_id = ?", userId).Find(&items).Error
	return
}

func (r userRoleRefRepository) DeleteByRoleId(c context.Context, roleId string) error {
	return r.GetDB(c).Where("role_id = ?", roleId).Delete(model.UserRoleRef{}).Error
}

// FindSystemByUserId 系统级分配（org_id 为空）
func (r userRoleRefRepository) FindSystemByUserId(c context.Context, userId string) (items []model.UserRoleRef, err error) {
	err = r.GetDB(c).Where("user_id = ? and (org_id = '' or org_id is null)", userId).Find(&items).Error
	return
}

// FindByUserIdAndOrg 某个组织内的分配
func (r userRoleRefRepository) FindByUserIdAndOrg(c context.Context, userId, orgId string) (items []model.UserRoleRef, err error) {
	err = r.GetDB(c).Where("user_id = ? and org_id = ?", userId, orgId).Find(&items).Error
	return
}

// FindByOrgId 组织内全部分配
func (r userRoleRefRepository) FindByOrgId(c context.Context, orgId string) (items []model.UserRoleRef, err error) {
	err = r.GetDB(c).Where("org_id = ?", orgId).Find(&items).Error
	return
}

func (r userRoleRefRepository) DeleteSystemByUserId(c context.Context, userId string) error {
	return r.GetDB(c).Where("user_id = ? and (org_id = '' or org_id is null)", userId).Delete(model.UserRoleRef{}).Error
}

func (r userRoleRefRepository) DeleteByUserIdAndOrg(c context.Context, userId, orgId string) error {
	return r.GetDB(c).Where("user_id = ? and org_id = ?", userId, orgId).Delete(model.UserRoleRef{}).Error
}

func (r userRoleRefRepository) DeleteByOrgId(c context.Context, orgId string) error {
	return r.GetDB(c).Where("org_id = ?", orgId).Delete(model.UserRoleRef{}).Error
}

// ExistsSystemByUserId 是否有任何系统级分配
func (r userRoleRefRepository) ExistsSystemByUserId(c context.Context, userId string) (bool, error) {
	var n int64
	err := r.GetDB(c).Model(&model.UserRoleRef{}).Where("user_id = ? and (org_id = '' or org_id is null)", userId).Count(&n).Error
	return n > 0, err
}
