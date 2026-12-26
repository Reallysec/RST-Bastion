// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"strings"

	"next-terminal/server/common"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"

	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
)

var UserPublicKeyService = new(userPublicKeyService)

type userPublicKeyService struct{}

// maxPublicKeysPerUser 每个用户最多登记的公钥数
const maxPublicKeysPerUser = 20

// Add 登记一把公钥。输入为 authorized_keys 格式的一行（可带注释），名称为空时使用注释
func (s userPublicKeyService) Add(c context.Context, userId, name, raw string) (*model.UserPublicKey, error) {
	raw = strings.TrimSpace(raw)
	if strings.ContainsAny(raw, "\r\n") {
		return nil, errors.New("一次只能添加一把公钥")
	}
	key, comment, options, _, err := ssh.ParseAuthorizedKey([]byte(raw))
	if err != nil {
		return nil, errors.New("公钥格式不正确，请粘贴 .pub 文件中的一整行")
	}
	if len(options) > 0 {
		return nil, errors.New("公钥不能带 authorized_keys 选项")
	}
	if strings.HasPrefix(key.Type(), "ssh-dss") {
		return nil, errors.New("不支持 DSA 公钥")
	}
	existing, err := repository.UserPublicKeyRepository.FindByUserId(c, userId)
	if err != nil {
		return nil, err
	}
	if len(existing) >= maxPublicKeysPerUser {
		return nil, errors.New("公钥数量已达上限")
	}
	fingerprint := ssh.FingerprintSHA256(key)
	if _, err := repository.UserPublicKeyRepository.FindByUserIdAndFingerprint(c, userId, fingerprint); err == nil {
		return nil, errors.New("你已登记过这把公钥")
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = strings.TrimSpace(comment)
	}
	if len([]rune(name)) > 100 {
		name = string([]rune(name)[:100])
	}
	item := &model.UserPublicKey{
		ID:          utils.UUID(),
		UserId:      userId,
		Name:        name,
		KeyType:     key.Type(),
		PublicKey:   strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
		Fingerprint: fingerprint,
		Created:     common.NowJsonTime(),
	}
	if err := repository.UserPublicKeyRepository.Create(c, item); err != nil {
		return nil, err
	}
	return item, nil
}

// Delete 删除自己的公钥
func (s userPublicKeyService) Delete(c context.Context, userId, id string) error {
	ok, err := repository.UserPublicKeyRepository.DeleteByIdAndUserId(c, id, userId)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("公钥不存在")
	}
	return nil
}

// Match 公钥是否由该用户登记，返回公钥记录 ID
func (s userPublicKeyService) Match(userId string, key ssh.PublicKey) (keyId string, found bool) {
	if key == nil || userId == "" {
		return "", false
	}
	item, err := repository.UserPublicKeyRepository.FindByUserIdAndFingerprint(context.TODO(), userId, ssh.FingerprintSHA256(key))
	if err != nil {
		return "", false
	}
	// 指纹相同再比对完整公钥
	stored, _, _, _, err := ssh.ParseAuthorizedKey([]byte(item.PublicKey))
	if err != nil || string(stored.Marshal()) != string(key.Marshal()) {
		return "", false
	}
	return item.ID, true
}
