// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"

	"next-terminal/server/model"
)

var AssetAccountRepository = new(assetAccountRepository)

type assetAccountRepository struct {
	baseRepository
}

func (r assetAccountRepository) FindByAssetId(c context.Context, assetId string) (o []model.AssetAccount, err error) {
	err = r.GetDB(c).Where("asset_id = ?", assetId).Order("created asc").Find(&o).Error
	if o == nil {
		o = make([]model.AssetAccount, 0)
	}
	return
}

func (r assetAccountRepository) FindAll(c context.Context) (o []model.AssetAccount, err error) {
	err = r.GetDB(c).Find(&o).Error
	return
}

func (r assetAccountRepository) FindById(c context.Context, id string) (o model.AssetAccount, err error) {
	err = r.GetDB(c).Where("id = ?", id).First(&o).Error
	return
}

func (r assetAccountRepository) Create(c context.Context, o *model.AssetAccount) error {
	return r.GetDB(c).Create(o).Error
}

// Update 整行更新（显式列，空值也写入）
func (r assetAccountRepository) Update(c context.Context, o *model.AssetAccount) error {
	return r.GetDB(c).Model(o).Select("name", "account_type", "username", "password", "private_key", "passphrase", "credential_id", "description", "encrypted", "privileged", "unmanaged").Updates(o).Error
}

func (r assetAccountRepository) DeleteById(c context.Context, id string) error {
	return r.GetDB(c).Where("id = ?", id).Delete(&model.AssetAccount{}).Error
}

func (r assetAccountRepository) DeleteByAssetId(c context.Context, assetId string) error {
	return r.GetDB(c).Where("asset_id = ?", assetId).Delete(&model.AssetAccount{}).Error
}

func (r assetAccountRepository) CountWithSecretsByAssetId(c context.Context, assetId string) (n int64, err error) {
	err = r.GetDB(c).Model(&model.AssetAccount{}).
		Where("asset_id = ? and ((password <> '' and password <> '-') or (private_key <> '' and private_key <> '-'))", assetId).
		Count(&n).Error
	return
}
