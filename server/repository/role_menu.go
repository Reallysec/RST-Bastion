// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"

	"next-terminal/server/model"
)

var RoleMenuRefRepository = &roleMenuRefRepository{}

type roleMenuRefRepository struct {
	baseRepository
}

func (r roleMenuRefRepository) CreateInBatches(ctx context.Context, items []*model.RoleMenuRef) error {
	if len(items) == 0 {
		return nil
	}
	return r.GetDB(ctx).CreateInBatches(items, 100).Error
}

func (r roleMenuRefRepository) FindByRoleId(ctx context.Context, roleId string) (items []model.RoleMenuRef, err error) {
	err = r.GetDB(ctx).Where("role_id = ?", roleId).Find(&items).Error
	return
}

func (r roleMenuRefRepository) DeleteByRoleId(ctx context.Context, roleId string) error {
	return r.GetDB(ctx).Where("role_id = ?", roleId).Delete(&model.RoleMenuRef{}).Error
}

func (r roleMenuRefRepository) DeleteByIdIn(ctx context.Context, array []string) error {
	return r.GetDB(ctx).Where("id in ?", array).Delete(&model.RoleMenuRef{}).Error
}
