// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/dto"
	"next-terminal/server/global/cache"
	"next-terminal/server/model"
	"next-terminal/server/repository"
)

// NewToken 生成 256 位随机登录令牌。
func NewToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// TokenID 返回令牌的 SHA-256 摘要，用作登录日志 ID。
// 数据库与接口中只出现摘要，泄露登录日志或备份不会泄露可用的令牌。
func TokenID(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// RevokeUserTokens 使用户的登录令牌立即失效；includeAccessTokens 为 true 时同时撤销 API 访问令牌（仅内存）。
func (service userService) RevokeUserTokens(userId string, includeAccessTokens bool) {
	for token, item := range cache.TokenManager.Items() {
		authorization, ok := item.Object.(dto.Authorization)
		if !ok || authorization.User == nil || authorization.User.ID != userId {
			continue
		}
		if authorization.Type == nt.AccessToken && !includeAccessTokens {
			continue
		}
		cache.TokenManager.Delete(token)
	}
	// 原生客户端连接令牌同样作废，并断开用它建立的在线连接
	NativeTokenService.RevokeUser(userId)
}

// revokeByLoginLogId 撤销与指定登录日志对应的令牌。
func (service userService) revokeByLoginLogId(id string) {
	for token := range cache.TokenManager.Items() {
		if TokenID(token) == id {
			cache.TokenManager.Delete(token)
		}
	}
}

// expireAliveLoginLogs 服务启动时调用：内存中的令牌已随进程丢失，将所有未退出的登录记录标记为已退出。
func (service userService) expireAliveLoginLogs() error {
	loginLogs, err := repository.LoginLogRepository.FindAliveLoginLogs(context.TODO())
	if err != nil {
		return err
	}
	for i := range loginLogs {
		_ = repository.LoginLogRepository.Update(context.TODO(), &model.LoginLog{ID: loginLogs[i].ID, LogoutTime: common.NowJsonTime()})
	}
	return service.FixUserOnlineState()
}

// RevokeAllCredentials 使用户的登录令牌和 API 访问令牌全部失效（含数据库中的 API 令牌，否则会被按摘要重新载入）。
// 改密码、管理员重置密码或双因素时调用：持有被盗令牌的人不能事先生成一个 API 令牌留作后门
func (service userService) RevokeAllCredentials(userId string) {
	service.RevokeUserTokens(userId, true)
	_ = AccessTokenService.DelAccessToken(context.TODO(), userId)
}
