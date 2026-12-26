// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"strings"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/dto"
	"next-terminal/server/env"
	"next-terminal/server/global/cache"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"

	"gorm.io/gorm"
)

var AccessTokenService = new(accessTokenService)

type accessTokenService struct {
	baseService
}

// accessTokenPrefix API 访问令牌明文的前缀
const accessTokenPrefix = "forever-"

// accessTokenHashPrefix 数据库只保存令牌摘要（与登录令牌一致），数据库或备份泄露不会泄露可用的令牌
const accessTokenHashPrefix = "sha256:"

func hashAccessToken(token string) string {
	return accessTokenHashPrefix + TokenID(token)
}

func (service accessTokenService) cache(token string, user *model.User) {
	cache.TokenManager.Set(token, dto.Authorization{
		Token:    token,
		Remember: false,
		Type:     nt.AccessToken,
		User:     user,
	}, cache.NoExpiration)
}

// GenAccessToken 生成新令牌并返回明文；明文只在此刻返回一次，之后无法再查看
func (service accessTokenService) GenAccessToken(userId string) (string, error) {
	token := accessTokenPrefix + utils.LongUUID()
	err := env.GetDB().Transaction(func(tx *gorm.DB) error {
		ctx := service.TxContext(context.Background(), tx)

		if err := service.DelAccessToken(ctx, userId); err != nil {
			return err
		}

		user, err := repository.UserRepository.FindById(ctx, userId)
		if err != nil {
			return err
		}

		accessToken := &model.AccessToken{
			ID:      utils.UUID(),
			UserId:  userId,
			Token:   hashAccessToken(token),
			Created: common.NowJsonTime(),
		}
		if err := repository.AccessTokenRepository.Create(ctx, accessToken); err != nil {
			return err
		}
		service.cache(token, &user)
		return nil
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// Lookup 内存中没有该令牌时（如服务重启后）按摘要从数据库查找并放入内存
func (service accessTokenService) Lookup(token string) bool {
	if !strings.HasPrefix(token, accessTokenPrefix) {
		return false
	}
	accessToken, err := repository.AccessTokenRepository.FindByToken(context.TODO(), hashAccessToken(token))
	if err != nil {
		return false
	}
	user, err := repository.UserRepository.FindById(context.TODO(), accessToken.UserId)
	if err != nil {
		return false
	}
	service.cache(token, &user)
	return true
}

// Reload 启动时调用：把旧版本以明文保存的令牌改为摘要（明文在此刻仍可放入内存，令牌继续可用）
func (service accessTokenService) Reload() error {
	accessTokens, err := repository.AccessTokenRepository.FindAll(context.TODO())
	if err != nil {
		return err
	}
	for _, accessToken := range accessTokens {
		user, err := repository.UserRepository.FindById(context.TODO(), accessToken.UserId)
		if err != nil {
			// 用户已删除：清理遗留令牌，不阻断启动
			_ = repository.AccessTokenRepository.DeleteByUserId(context.TODO(), accessToken.UserId)
			continue
		}
		if strings.HasPrefix(accessToken.Token, accessTokenHashPrefix) {
			continue
		}
		if err := repository.AccessTokenRepository.UpdateToken(context.TODO(), accessToken.ID, hashAccessToken(accessToken.Token)); err != nil {
			return err
		}
		service.cache(accessToken.Token, &user)
	}
	return nil
}

func (service accessTokenService) DelAccessToken(ctx context.Context, userId string) error {
	_, err := repository.AccessTokenRepository.FindByUserId(ctx, userId)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	// 内存中以明文为键，按用户撤销
	for token, item := range cache.TokenManager.Items() {
		if a, ok := item.Object.(dto.Authorization); ok && a.Type == nt.AccessToken && a.User != nil && a.User.ID == userId {
			cache.TokenManager.Delete(token)
		}
	}
	return repository.AccessTokenRepository.DeleteByUserId(ctx, userId)
}
