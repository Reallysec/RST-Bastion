// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"

	"next-terminal/server/model"
)

var CommandFilterRepository = new(commandFilterRepository)

type commandFilterRepository struct {
	baseRepository
}

func (r commandFilterRepository) FindAll(c context.Context) (o []model.CommandFilter, err error) {
	err = r.GetDB(c).Order("name asc").Find(&o).Error
	if o == nil {
		o = make([]model.CommandFilter, 0)
	}
	return
}

// Find 分页查询，附带每个过滤器的规则数
func (r commandFilterRepository) Find(c context.Context, pageIndex, pageSize int, name, order, field string) (o []model.CommandFilterForPage, total int64, err error) {
	db := r.GetDB(c).Table("command_filters").
		Select("command_filters.id, command_filters.name, command_filters.created, (select count(*) from command_filter_rules where command_filter_rules.command_filter_id = command_filters.id) as rule_count")
	dbCounter := r.GetDB(c).Table("command_filters")
	if len(name) > 0 {
		db = db.Where("command_filters.name like ?", "%"+name+"%")
		dbCounter = dbCounter.Where("command_filters.name like ?", "%"+name+"%")
	}
	if err = dbCounter.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	if order == "ascend" {
		order = "asc"
	} else {
		order = "desc"
	}
	if field != "name" {
		field = "created"
	}
	err = db.Order("command_filters." + field + " " + order).Offset((pageIndex - 1) * pageSize).Limit(pageSize).Scan(&o).Error
	if o == nil {
		o = make([]model.CommandFilterForPage, 0)
	}
	return
}

func (r commandFilterRepository) FindById(c context.Context, id string) (m model.CommandFilter, err error) {
	err = r.GetDB(c).Where("id = ?", id).First(&m).Error
	return
}

func (r commandFilterRepository) Create(c context.Context, m *model.CommandFilter) error {
	return r.GetDB(c).Create(m).Error
}

func (r commandFilterRepository) UpdateName(c context.Context, id, name string) error {
	return r.GetDB(c).Model(&model.CommandFilter{}).Where("id = ?", id).Update("name", name).Error
}

// DeleteById 删除过滤器及其规则。规则是子表（没有 org_id）：先在 c 所在组织内确认过滤器存在，
// 否则按 command_filter_id 删除会删掉其他组织的规则（docs/MULTI_ORG.md 1.3）
func (r commandFilterRepository) DeleteById(c context.Context, id string) error {
	if _, err := r.FindById(c, id); err != nil {
		return err
	}
	if err := r.GetDB(c).Where("command_filter_id = ?", id).Delete(&model.CommandFilterRule{}).Error; err != nil {
		return err
	}
	return r.GetDB(c).Where("id = ?", id).Delete(&model.CommandFilter{}).Error
}

// CountAuthorisedRefs 引用该过滤器的资产授权数
func (r commandFilterRepository) CountAuthorisedRefs(c context.Context, id string) (n int64, err error) {
	err = r.GetDB(c).Model(&model.Authorised{}).Where("command_filter_id = ?", id).Count(&n).Error
	return
}

func (r commandFilterRepository) FindRules(c context.Context, commandFilterId string) (o []model.CommandFilterRule, err error) {
	err = r.GetDB(c).Where("command_filter_id = ?", commandFilterId).Order("priority asc, created asc").Find(&o).Error
	if o == nil {
		o = make([]model.CommandFilterRule, 0)
	}
	return
}

// FindRuleById 按 ID 读取规则，并确认所属过滤器在 c 所在组织内，查不到时返回 gorm.ErrRecordNotFound
func (r commandFilterRepository) FindRuleById(c context.Context, id string) (m model.CommandFilterRule, err error) {
	if err = r.GetDB(c).Where("id = ?", id).First(&m).Error; err != nil {
		return
	}
	if _, err = r.FindById(c, m.CommandFilterId); err != nil {
		return model.CommandFilterRule{}, err
	}
	return
}

func (r commandFilterRepository) CreateRule(c context.Context, m *model.CommandFilterRule) error {
	return r.GetDB(c).Create(m).Error
}

// UpdateRule 整条覆盖（Select("*")：enabled=false、priority=0 等零值也要写入）
func (r commandFilterRepository) UpdateRule(c context.Context, m *model.CommandFilterRule) error {
	return r.GetDB(c).Model(m).Select("type", "command", "action", "priority", "enabled").Updates(m).Error
}

// DeleteRuleById 删除规则：所属过滤器必须在 c 所在组织内
func (r commandFilterRepository) DeleteRuleById(c context.Context, id string) error {
	if _, err := r.FindRuleById(c, id); err != nil {
		return err
	}
	return r.GetDB(c).Where("id = ?", id).Delete(&model.CommandFilterRule{}).Error
}
