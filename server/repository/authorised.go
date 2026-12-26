// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"

	"next-terminal/server/dto"
	"next-terminal/server/model"
)

var AuthorisedRepository = new(authorisedRepository)

type authorisedRepository struct {
	baseRepository
}

func (r authorisedRepository) Create(c context.Context, m *model.Authorised) error {
	return r.GetDB(c).Create(m).Error
}

func (r authorisedRepository) CreateInBatches(c context.Context, m []model.Authorised) error {
	return r.GetDB(c).CreateInBatches(m, 100).Error
}

func (r authorisedRepository) DeleteByUserId(c context.Context, userId string) error {
	return r.GetDB(c).Where("user_id = ?", userId).Delete(model.Authorised{}).Error
}

func (r authorisedRepository) DeleteByUserGroupId(c context.Context, userGroupId string) error {
	return r.GetDB(c).Where("user_group_id = ?", userGroupId).Delete(model.Authorised{}).Error
}

func (r authorisedRepository) DeleteByAssetId(c context.Context, assetId string) error {
	return r.GetDB(c).Where("asset_id = ?", assetId).Delete(model.Authorised{}).Error
}

func (r authorisedRepository) FindByUserId(c context.Context, userId string) (items []model.Authorised, err error) {
	err = r.GetDB(c).Where("user_id = ?", userId).Find(&items).Error
	return
}

func (r authorisedRepository) FindById(c context.Context, id string) (item model.Authorised, err error) {
	err = r.GetDB(c).Where("id = ?", id).First(&item).Error
	return
}

func (r authorisedRepository) FindByUserGroupId(c context.Context, userGroupId string) (items []model.Authorised, err error) {
	err = r.GetDB(c).Where("user_group_id = ?", userGroupId).Find(&items).Error
	return
}

func (r authorisedRepository) FindByUserGroupIdIn(c context.Context, userGroupIds []string) (items []model.Authorised, err error) {
	err = r.GetDB(c).Where("user_group_id in ?", userGroupIds).Find(&items).Error
	return
}

func (r authorisedRepository) FindAll(c context.Context, userId, userGroupId, assetId string) (items []model.Authorised, err error) {
	db := r.GetDB(c)
	if userId != "" {
		db = db.Where("user_id = ?", userId)
	}
	if userGroupId != "" {
		db = db.Where("user_group_id = ?", userGroupId)
	}
	if assetId != "" {
		db = db.Where("asset_id = ?", assetId)
	}
	err = db.Find(&items).Error
	return
}

func (r authorisedRepository) FindAssetPage(c context.Context, pageIndex, pageSize int, assetName, userId, userGroupId string) (o []dto.AssetPageForAuthorised, total int64, err error) {
	// 以授权记录为主表：原实现从资产表 left join 并按资产分组计数，总数与列表不一致
	db := r.GetDB(c).Table("authorised").
		Select("authorised.id, authorised.created, authorised.valid_from, authorised.valid_to, authorised.accounts, assets.id as asset_id, assets.name as asset_name, strategies.id as strategy_id, strategies.name as strategy_name, command_filters.name as command_filter_name ").
		Joins("inner join assets on assets.id = authorised.asset_id").
		Joins("left join strategies on strategies.id = authorised.strategy_id").
		Joins("left join command_filters on command_filters.id = authorised.command_filter_id")
	dbCounter := r.GetDB(c).Table("authorised").Joins("inner join assets on assets.id = authorised.asset_id")

	if assetName != "" {
		db = db.Where("assets.name like ?", "%"+assetName+"%")
		dbCounter = dbCounter.Where("assets.name like ?", "%"+assetName+"%")
	}

	if userId != "" {
		db = db.Where("authorised.user_id = ?", userId)
		dbCounter = dbCounter.Where("authorised.user_id = ?", userId)
	}

	if userGroupId != "" {
		db = db.Where("authorised.user_group_id = ?", userGroupId)
		dbCounter = dbCounter.Where("authorised.user_group_id = ?", userGroupId)
	}

	err = dbCounter.Count(&total).Error
	if err != nil {
		return nil, 0, err
	}

	err = db.Order("authorised.created desc").Offset((pageIndex - 1) * pageSize).Limit(pageSize).Find(&o).Error
	if o == nil {
		o = make([]dto.AssetPageForAuthorised, 0)
	}
	return
}

func (r authorisedRepository) DeleteById(c context.Context, id string) error {
	return r.GetDB(c).Where("id = ?", id).Delete(model.Authorised{}).Error
}

func (r authorisedRepository) FindUserPage(c context.Context, pageIndex, pageSize int, userName, assetId string) (o []dto.UserPageForAuthorised, total int64, err error) {
	// 原实现的计数查询用的是资产表，按用户名搜索时直接 SQL 报错
	db := r.GetDB(c).Table("authorised").
		Select("authorised.id, authorised.created, authorised.valid_from, authorised.valid_to, authorised.accounts, users.id as user_id, users.nickname as user_name, strategies.id as strategy_id, strategies.name as strategy_name, command_filters.name as command_filter_name ").
		Joins("inner join users on users.id = authorised.user_id").
		Joins("left join strategies on strategies.id = authorised.strategy_id").
		Joins("left join command_filters on command_filters.id = authorised.command_filter_id")
	dbCounter := r.GetDB(c).Table("authorised").Joins("inner join users on users.id = authorised.user_id")

	if userName != "" {
		db = db.Where("users.nickname like ?", "%"+userName+"%")
		dbCounter = dbCounter.Where("users.nickname like ?", "%"+userName+"%")
	}

	if assetId != "" {
		db = db.Where("authorised.asset_id = ?", assetId)
		dbCounter = dbCounter.Where("authorised.asset_id = ?", assetId)
	}

	err = dbCounter.Count(&total).Error
	if err != nil {
		return nil, 0, err
	}

	err = db.Order("authorised.created desc").Offset((pageIndex - 1) * pageSize).Limit(pageSize).Find(&o).Error
	if o == nil {
		o = make([]dto.UserPageForAuthorised, 0)
	}
	return
}

func (r authorisedRepository) FindUserGroupPage(c context.Context, pageIndex, pageSize int, userName, assetId string) (o []dto.UserGroupPageForAuthorised, total int64, err error) {
	db := r.GetDB(c).Table("authorised").
		Select("authorised.id, authorised.created, authorised.valid_from, authorised.valid_to, authorised.accounts, user_groups.id as user_group_id, user_groups.name as user_group_name, strategies.id as strategy_id, strategies.name as strategy_name, command_filters.name as command_filter_name ").
		Joins("inner join user_groups on user_groups.id = authorised.user_group_id").
		Joins("left join strategies on strategies.id = authorised.strategy_id").
		Joins("left join command_filters on command_filters.id = authorised.command_filter_id")
	dbCounter := r.GetDB(c).Table("authorised").Joins("inner join user_groups on user_groups.id = authorised.user_group_id")

	if userName != "" {
		db = db.Where("user_groups.name like ?", "%"+userName+"%")
		dbCounter = dbCounter.Where("user_groups.name like ?", "%"+userName+"%")
	}

	if assetId != "" {
		db = db.Where("authorised.asset_id = ?", assetId)
		dbCounter = dbCounter.Where("authorised.asset_id = ?", assetId)
	}

	err = dbCounter.Count(&total).Error
	if err != nil {
		return nil, 0, err
	}

	err = db.Order("authorised.created desc").Offset((pageIndex - 1) * pageSize).Limit(pageSize).Find(&o).Error
	if o == nil {
		o = make([]dto.UserGroupPageForAuthorised, 0)
	}
	return
}

func (r authorisedRepository) DeleteByNodeIds(c context.Context, nodeIds []string) error {
	if len(nodeIds) == 0 {
		return nil
	}
	return r.GetDB(c).Where("node_id in ?", nodeIds).Delete(model.Authorised{}).Error
}

// FindNodePage 用户或用户组的节点授权
func (r authorisedRepository) FindNodePage(c context.Context, pageIndex, pageSize int, userId, userGroupId string) (o []dto.NodePageForAuthorised, total int64, err error) {
	db := r.GetDB(c).Table("authorised").
		Select("authorised.id, authorised.created, authorised.valid_from, authorised.valid_to, authorised.accounts, asset_nodes.id as node_id, asset_nodes.name as node_name, strategies.id as strategy_id, strategies.name as strategy_name, command_filters.name as command_filter_name ").
		Joins("inner join asset_nodes on asset_nodes.id = authorised.node_id").
		Joins("left join strategies on strategies.id = authorised.strategy_id").
		Joins("left join command_filters on command_filters.id = authorised.command_filter_id")
	dbCounter := r.GetDB(c).Table("authorised").Joins("inner join asset_nodes on asset_nodes.id = authorised.node_id")
	if userId != "" {
		db = db.Where("authorised.user_id = ?", userId)
		dbCounter = dbCounter.Where("authorised.user_id = ?", userId)
	}
	if userGroupId != "" {
		db = db.Where("authorised.user_group_id = ?", userGroupId)
		dbCounter = dbCounter.Where("authorised.user_group_id = ?", userGroupId)
	}
	if err = dbCounter.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	err = db.Order("authorised.created desc").Offset((pageIndex - 1) * pageSize).Limit(pageSize).Find(&o).Error
	if o == nil {
		o = make([]dto.NodePageForAuthorised, 0)
	}
	return
}

// FindTicketGrantsByUserId 用户经工单获得的授权
func (r authorisedRepository) FindTicketGrantsByUserId(c context.Context, userId string) (items []model.Authorised, err error) {
	err = r.GetDB(c).Where("user_id = ? and ticket_id <> ''", userId).Find(&items).Error
	return
}

// FindTicketGrantsExpired 已过有效期的工单授权（validTo 为 Unix 毫秒）
func (r authorisedRepository) FindTicketGrantsExpired(c context.Context, nowMs int64) (items []model.Authorised, err error) {
	err = r.GetDB(c).Where("ticket_id <> '' and valid_to > 0 and valid_to <= ?", nowMs).Find(&items).Error
	return
}

func (r authorisedRepository) FindByTicketId(c context.Context, ticketId string) (items []model.Authorised, err error) {
	err = r.GetDB(c).Where("ticket_id = ?", ticketId).Find(&items).Error
	return
}

func (r authorisedRepository) DeleteByTicketId(c context.Context, ticketId string) error {
	return r.GetDB(c).Where("ticket_id = ?", ticketId).Delete(model.Authorised{}).Error
}
