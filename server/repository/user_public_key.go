// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"

	"next-terminal/server/common"
	"next-terminal/server/model"
)

var UserPublicKeyRepository = new(userPublicKeyRepository)

type userPublicKeyRepository struct {
	baseRepository
}

func (r userPublicKeyRepository) FindByUserId(c context.Context, userId string) (o []model.UserPublicKey, err error) {
	err = r.GetDB(c).Where("user_id = ?", userId).Order("created asc").Find(&o).Error
	if o == nil {
		o = make([]model.UserPublicKey, 0)
	}
	return
}

func (r userPublicKeyRepository) FindByUserIdAndFingerprint(c context.Context, userId, fingerprint string) (o model.UserPublicKey, err error) {
	err = r.GetDB(c).Where("user_id = ? and fingerprint = ?", userId, fingerprint).First(&o).Error
	return
}

func (r userPublicKeyRepository) Create(c context.Context, o *model.UserPublicKey) error {
	return r.GetDB(c).Create(o).Error
}

// DeleteByIdAndUserId 只删除属于该用户的公钥，返回是否删除了记录
func (r userPublicKeyRepository) DeleteByIdAndUserId(c context.Context, id, userId string) (bool, error) {
	res := r.GetDB(c).Where("id = ? and user_id = ?", id, userId).Delete(&model.UserPublicKey{})
	return res.RowsAffected > 0, res.Error
}

func (r userPublicKeyRepository) DeleteByUserId(c context.Context, userId string) error {
	return r.GetDB(c).Where("user_id = ?", userId).Delete(&model.UserPublicKey{}).Error
}

func (r userPublicKeyRepository) TouchLastUsed(c context.Context, id string) error {
	now := common.NowJsonTime()
	return r.GetDB(c).Model(&model.UserPublicKey{}).Where("id = ?", id).Update("last_used", &now).Error
}
