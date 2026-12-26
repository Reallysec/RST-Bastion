// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"

	"next-terminal/server/model"
)

var AccessTokenRepository = new(accessTokenRepository)

type accessTokenRepository struct {
	baseRepository
}

func (repo accessTokenRepository) FindByUserId(ctx context.Context, userId string) (o model.AccessToken, err error) {
	err = repo.GetDB(ctx).Where("user_id = ?", userId).First(&o).Error
	return
}

func (repo accessTokenRepository) DeleteByUserId(ctx context.Context, userId string) error {
	return repo.GetDB(ctx).Where("user_id = ?", userId).Delete(&model.AccessToken{}).Error
}

func (repo accessTokenRepository) Create(ctx context.Context, o *model.AccessToken) error {
	return repo.GetDB(ctx).Create(o).Error
}

func (repo accessTokenRepository) FindAll(ctx context.Context) (o []model.AccessToken, err error) {
	err = repo.GetDB(ctx).Find(&o).Error
	return
}

func (repo accessTokenRepository) FindByToken(ctx context.Context, token string) (o model.AccessToken, err error) {
	err = repo.GetDB(ctx).Where("token = ?", token).First(&o).Error
	return
}

func (repo accessTokenRepository) UpdateToken(ctx context.Context, id, token string) error {
	return repo.GetDB(ctx).Model(&model.AccessToken{}).Where("id = ?", id).Update("token", token).Error
}
