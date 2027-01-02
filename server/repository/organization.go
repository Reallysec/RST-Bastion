// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"
	"slices"

	"next-terminal/server/model"
)

var OrganizationRepository = new(organizationRepository)

type organizationRepository struct {
	baseRepository
}

func (r organizationRepository) FindAll(c context.Context) (o []model.Organization, err error) {
	err = r.GetDB(c).Order("created asc").Find(&o).Error
	if o == nil {
		o = make([]model.Organization, 0)
	}
	return
}

func (r organizationRepository) FindByIds(c context.Context, ids []string) (o []model.Organization, err error) {
	if len(ids) == 0 {
		return make([]model.Organization, 0), nil
	}
	err = r.GetDB(c).Where("id in ?", ids).Order("created asc").Find(&o).Error
	return
}

func (r organizationRepository) FindById(c context.Context, id string) (m model.Organization, err error) {
	err = r.GetDB(c).Where("id = ?", id).First(&m).Error
	return
}

func (r organizationRepository) ExistsById(c context.Context, id string) (bool, error) {
	var n int64
	err := r.GetDB(c).Model(&model.Organization{}).Where("id = ?", id).Count(&n).Error
	return n > 0, err
}

func (r organizationRepository) ExistsByName(c context.Context, name, excludeId string) (bool, error) {
	var n int64
	err := r.GetDB(c).Model(&model.Organization{}).Where("name = ? and id <> ?", name, excludeId).Count(&n).Error
	return n > 0, err
}

func (r organizationRepository) Create(c context.Context, m *model.Organization) error {
	return r.GetDB(c).Create(m).Error
}

func (r organizationRepository) DeleteById(c context.Context, id string) error {
	return r.GetDB(c).Where("id = ?", id).Delete(&model.Organization{}).Error
}

var OrgMemberRepository = new(orgMemberRepository)

type orgMemberRepository struct {
	baseRepository
}

func (r orgMemberRepository) FindOrgIdsByUserId(c context.Context, userId string) (o []string, err error) {
	err = r.GetDB(c).Model(&model.OrgMember{}).Where("user_id = ?", userId).Order("created asc").Pluck("org_id", &o).Error
	return
}

func (r orgMemberRepository) FindUserIdsByOrgId(c context.Context, orgId string) (o []string, err error) {
	err = r.GetDB(c).Model(&model.OrgMember{}).Where("org_id = ?", orgId).Pluck("user_id", &o).Error
	return
}

func (r orgMemberRepository) IsMember(c context.Context, orgId, userId string) (bool, error) {
	var ids []string
	err := r.GetDB(c).Model(&model.OrgMember{}).Where("org_id = ? and user_id = ?", orgId, userId).Pluck("user_id", &ids).Error
	return slices.Contains(ids, userId), err // MySQL 的比较不区分大小写，见 UserRepository.FindById
}

// CountMembers 在 userIds 中属于组织 orgId 的人数
func (r orgMemberRepository) CountMembers(c context.Context, orgId string, userIds []string) (int64, error) {
	if len(userIds) == 0 {
		return 0, nil
	}
	var n int64
	err := r.GetDB(c).Model(&model.OrgMember{}).Where("org_id = ? and user_id in ?", orgId, userIds).Count(&n).Error
	return n, err
}

// Add 加入组织，已是成员时不报错
func (r orgMemberRepository) Add(c context.Context, m *model.OrgMember) error {
	m.ID = model.OrgMemberID(m.OrgId, m.UserId)
	exists, err := r.IsMember(c, m.OrgId, m.UserId)
	if err != nil || exists {
		return err
	}
	return r.GetDB(c).Create(m).Error
}

func (r orgMemberRepository) DeleteByUserId(c context.Context, userId string) error {
	return r.GetDB(c).Where("user_id = ?", userId).Delete(&model.OrgMember{}).Error
}

func (r orgMemberRepository) DeleteByOrgId(c context.Context, orgId string) error {
	return r.GetDB(c).Where("org_id = ?", orgId).Delete(&model.OrgMember{}).Error
}
