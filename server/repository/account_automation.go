// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"

	"next-terminal/server/common"
	"next-terminal/server/model"
)

var AccountTemplateRepository = new(accountTemplateRepository)
var AccountChangeRecordRepository = new(accountChangeRecordRepository)
var DiscoveredAccountRepository = new(discoveredAccountRepository)

// ---------------------------------------------------------------- 账号模板

type accountTemplateRepository struct {
	baseRepository
}

func (r accountTemplateRepository) Find(c context.Context, pageIndex, pageSize int, name string) (o []model.AccountTemplate, total int64, err error) {
	db := r.GetDB(c).Model(&model.AccountTemplate{})
	if name != "" {
		db = db.Where("name like ? or username like ?", "%"+name+"%", "%"+name+"%")
	}
	if err = db.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	err = db.Order("created desc").Offset((pageIndex - 1) * pageSize).Limit(pageSize).Find(&o).Error
	if o == nil {
		o = make([]model.AccountTemplate, 0)
	}
	return
}

func (r accountTemplateRepository) FindAll(c context.Context) (o []model.AccountTemplate, err error) {
	err = r.GetDB(c).Order("created asc").Find(&o).Error
	return
}

func (r accountTemplateRepository) FindById(c context.Context, id string) (o model.AccountTemplate, err error) {
	err = r.GetDB(c).Where("id = ?", id).First(&o).Error
	return
}

func (r accountTemplateRepository) Create(c context.Context, o *model.AccountTemplate) error {
	return r.GetDB(c).Create(o).Error
}

// Update 整行更新（显式列，空值也写入）
func (r accountTemplateRepository) Update(c context.Context, o *model.AccountTemplate) error {
	return r.GetDB(c).Model(o).Select("name", "username", "secret_type", "secret_policy", "password", "private_key", "passphrase",
		"password_length", "password_charset", "privileged", "protocols", "auto_push", "description", "encrypted", "updated").Updates(o).Error
}

func (r accountTemplateRepository) DeleteById(c context.Context, id string) error {
	return r.GetDB(c).Where("id = ?", id).Delete(&model.AccountTemplate{}).Error
}

func (r accountTemplateRepository) FindTargets(c context.Context, templateId string) (o []model.AccountTemplateTarget, err error) {
	err = r.GetDB(c).Where("template_id = ?", templateId).Find(&o).Error
	return
}

func (r accountTemplateRepository) FindAllTargets(c context.Context) (o []model.AccountTemplateTarget, err error) {
	err = r.GetDB(c).Find(&o).Error
	return
}

// FindTargetsByTargetIds 绑定到这些资产或节点的模板范围
func (r accountTemplateRepository) FindTargetsByTargetIds(c context.Context, targetType string, ids []string) (o []model.AccountTemplateTarget, err error) {
	if len(ids) == 0 {
		return nil, nil
	}
	err = r.GetDB(c).Where("target_type = ? and target_id in ?", targetType, ids).Find(&o).Error
	return
}

func (r accountTemplateRepository) CreateTarget(c context.Context, o *model.AccountTemplateTarget) error {
	return r.GetDB(c).Create(o).Error
}

func (r accountTemplateRepository) DeleteTargetsByTemplateId(c context.Context, templateId string) error {
	return r.GetDB(c).Where("template_id = ?", templateId).Delete(&model.AccountTemplateTarget{}).Error
}

func (r accountTemplateRepository) DeleteTargetsByTargetIds(c context.Context, targetType string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	return r.GetDB(c).Where("target_type = ? and target_id in ?", targetType, ids).Delete(&model.AccountTemplateTarget{}).Error
}

// ---------------------------------------------------------------- 资产账号上的自动化字段

// FindByTemplateId 由模板创建的账号
func (r assetAccountRepository) FindByTemplateId(c context.Context, templateId string) (o []model.AssetAccount, err error) {
	err = r.GetDB(c).Where("template_id = ?", templateId).Order("created asc").Find(&o).Error
	return
}

func (r assetAccountRepository) FindByIds(c context.Context, ids []string) (o []model.AssetAccount, err error) {
	if len(ids) == 0 {
		return nil, nil
	}
	err = r.GetDB(c).Where("id in ?", ids).Order("created asc").Find(&o).Error
	return
}

func (r assetAccountRepository) FindByAssetIds(c context.Context, assetIds []string) (o []model.AssetAccount, err error) {
	if len(assetIds) == 0 {
		return nil, nil
	}
	err = r.GetDB(c).Where("asset_id in ?", assetIds).Order("created asc").Find(&o).Error
	return
}

// UpdateLifecycle 写入模板关联、特权标记；withSecrets 时连同密钥一起写（只在密钥确实变化时，避免覆盖刚改好的密钥）
func (r assetAccountRepository) UpdateLifecycle(c context.Context, o *model.AssetAccount, withSecrets bool) error {
	cols := []interface{}{"account_type", "username", "template_id", "source", "privileged", "unmanaged"}
	if withSecrets {
		cols = append(cols, "password", "private_key", "passphrase", "encrypted")
	}
	return r.GetDB(c).Model(o).Select("name", cols...).Updates(o).Error
}

// UpdateMeta 编辑账号但密钥没变：不写密钥列
func (r assetAccountRepository) UpdateMeta(c context.Context, o *model.AssetAccount) error {
	return r.GetDB(c).Model(o).Select("name", "account_type", "username", "credential_id", "description", "privileged", "unmanaged").Updates(o).Error
}

func (r assetAccountRepository) UpdatePushStatus(c context.Context, id, status string) error {
	return r.GetDB(c).Model(&model.AssetAccount{ID: id}).Select("push_status", "pushed_at").
		Updates(&model.AssetAccount{PushStatus: status, PushedAt: common.NowJsonTime()}).Error
}

func (r assetAccountRepository) UpdateRotateStatus(c context.Context, id, status string) error {
	return r.GetDB(c).Model(&model.AssetAccount{ID: id}).Select("rotate_status", "rotated_at").
		Updates(&model.AssetAccount{RotateStatus: status, RotatedAt: common.NowJsonTime()}).Error
}

// ClearTemplate 模板删除后保留账号，只解除关联
func (r assetAccountRepository) ClearTemplate(c context.Context, templateId string) error {
	return r.GetDB(c).Model(&model.AssetAccount{}).Where("template_id = ?", templateId).
		Updates(map[string]interface{}{"template_id": "", "source": ""}).Error
}

// ---------------------------------------------------------------- 执行记录

type accountChangeRecordRepository struct {
	baseRepository
}

type AccountChangeFilter struct {
	Kind      string
	Status    string
	AssetId   string
	AccountId string
	Keyword   string // 资产名或用户名
	JobId     string
}

func (r accountChangeRecordRepository) Create(c context.Context, o *model.AccountChangeRecord) error {
	return r.GetDB(c).Create(o).Error
}

func (r accountChangeRecordRepository) Find(c context.Context, pageIndex, pageSize int, f AccountChangeFilter) (o []model.AccountChangeRecord, total int64, err error) {
	db := r.GetDB(c).Model(&model.AccountChangeRecord{})
	if f.Kind != "" {
		db = db.Where("kind = ?", f.Kind)
	}
	if f.Status != "" {
		db = db.Where("status = ?", f.Status)
	}
	if f.AssetId != "" {
		db = db.Where("asset_id = ?", f.AssetId)
	}
	if f.AccountId != "" {
		db = db.Where("account_id = ?", f.AccountId)
	}
	if f.JobId != "" {
		db = db.Where("job_id = ?", f.JobId)
	}
	if f.Keyword != "" {
		db = db.Where("asset_name like ? or username like ?", "%"+f.Keyword+"%", "%"+f.Keyword+"%")
	}
	if err = db.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	err = db.Order("created desc").Offset((pageIndex - 1) * pageSize).Limit(pageSize).Find(&o).Error
	if o == nil {
		o = make([]model.AccountChangeRecord, 0)
	}
	return
}

// ---------------------------------------------------------------- 发现的账号

type discoveredAccountRepository struct {
	baseRepository
}

type DiscoveredFilter struct {
	AssetId  string
	Status   string
	Username string
}

func (r discoveredAccountRepository) Find(c context.Context, pageIndex, pageSize int, f DiscoveredFilter) (o []model.DiscoveredAccount, total int64, err error) {
	db := r.GetDB(c).Model(&model.DiscoveredAccount{})
	if f.AssetId != "" {
		db = db.Where("asset_id = ?", f.AssetId)
	}
	if f.Status != "" {
		db = db.Where("status = ?", f.Status)
	}
	if f.Username != "" {
		db = db.Where("username like ?", "%"+f.Username+"%")
	}
	if err = db.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	err = db.Order("last_seen desc, username asc").Offset((pageIndex - 1) * pageSize).Limit(pageSize).Find(&o).Error
	if o == nil {
		o = make([]model.DiscoveredAccount, 0)
	}
	return
}

func (r discoveredAccountRepository) FindByAssetId(c context.Context, assetId string) (o []model.DiscoveredAccount, err error) {
	err = r.GetDB(c).Where("asset_id = ?", assetId).Find(&o).Error
	return
}

func (r discoveredAccountRepository) FindByIds(c context.Context, ids []string) (o []model.DiscoveredAccount, err error) {
	if len(ids) == 0 {
		return nil, nil
	}
	err = r.GetDB(c).Where("id in ?", ids).Find(&o).Error
	return
}

func (r discoveredAccountRepository) Create(c context.Context, o *model.DiscoveredAccount) error {
	return r.GetDB(c).Create(o).Error
}

func (r discoveredAccountRepository) Save(c context.Context, o *model.DiscoveredAccount) error {
	return r.GetDB(c).Model(o).Select("uid", "home", "shell", "sudo", "sudo_groups", "last_login", "status", "missing", "last_seen").Updates(o).Error
}

func (r discoveredAccountRepository) UpdateStatus(c context.Context, ids []string, status string) error {
	if len(ids) == 0 {
		return nil
	}
	return r.GetDB(c).Model(&model.DiscoveredAccount{}).Where("id in ?", ids).Update("status", status).Error
}

func (r discoveredAccountRepository) DeleteByAssetId(c context.Context, assetId string) error {
	return r.GetDB(c).Where("asset_id = ?", assetId).Delete(&model.DiscoveredAccount{}).Error
}

// FindPasswordChanges 改密与推送记录（发现不改变密钥，不包含）
func (r accountChangeRecordRepository) FindPasswordChanges(c context.Context, pageIndex, pageSize int, f AccountChangeFilter) (o []model.AccountChangeRecord, total int64, err error) {
	if f.Kind != "" && f.Kind != model.AccountChangeRotate && f.Kind != model.AccountChangePush {
		return make([]model.AccountChangeRecord, 0), 0, nil
	}
	db := r.GetDB(c).Model(&model.AccountChangeRecord{})
	if f.Kind != "" {
		db = db.Where("kind = ?", f.Kind)
	} else {
		db = db.Where("kind in ?", []string{model.AccountChangeRotate, model.AccountChangePush})
	}
	if f.Status != "" {
		db = db.Where("status = ?", f.Status)
	}
	if f.Keyword != "" {
		db = db.Where("asset_name like ? or username like ?", "%"+f.Keyword+"%", "%"+f.Keyword+"%")
	}
	if err = db.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	err = db.Order("created desc").Offset((pageIndex - 1) * pageSize).Limit(pageSize).Find(&o).Error
	if o == nil {
		o = make([]model.AccountChangeRecord, 0)
	}
	return
}
