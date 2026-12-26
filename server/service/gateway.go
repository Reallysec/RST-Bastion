// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"strings"

	"next-terminal/server/common/orgctx"
	"next-terminal/server/common/term"
	"next-terminal/server/config"
	"next-terminal/server/global/gateway"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

var GatewayService = new(gatewayService)

type gatewayService struct{}

// 接入网关的密码、私钥、口令原先明文入库；现在与资产一样用 v2 格式加密。
// 没有 v2 前缀的值视为历史明文，读取时原样使用，启动时由 MigrateLegacySecrets 加密。
func gatewaySecrets(m *model.AccessGateway) []*string {
	return []*string{&m.Password, &m.PrivateKey, &m.Passphrase}
}

func (r gatewayService) Encrypt(m *model.AccessGateway, key []byte) error {
	for _, p := range gatewaySecrets(m) {
		if !isSecret(*p) || strings.HasPrefix(*p, "v2:") {
			continue
		}
		enc, err := utils.EncryptString(*p, key)
		if err != nil {
			return err
		}
		*p = enc
	}
	return nil
}

func (r gatewayService) Decrypt(m *model.AccessGateway, key []byte) error {
	for _, p := range gatewaySecrets(m) {
		if !strings.HasPrefix(*p, "v2:") {
			continue
		}
		plain, err := utils.DecryptString(*p, key)
		if err != nil {
			return err
		}
		*p = plain
	}
	return nil
}

// HasPlaintext 是否还有未加密的密钥字段
func (r gatewayService) HasPlaintext(m *model.AccessGateway) bool {
	for _, p := range gatewaySecrets(m) {
		if isSecret(*p) && !strings.HasPrefix(*p, "v2:") {
			return true
		}
	}
	return false
}

func (r gatewayService) Create(ctx context.Context, m *model.AccessGateway) error {
	if err := r.Encrypt(m, config.GlobalCfg.EncryptionPassword); err != nil {
		return err
	}
	if err := repository.GatewayRepository.Create(ctx, m); err != nil {
		return err
	}
	return r.reloadFromDB(m.ID)
}

// UpdateById 密钥字段留空表示保持原值（Updates 不写零值）
func (r gatewayService) UpdateById(ctx context.Context, m *model.AccessGateway, id string) error {
	old, oldErr := r.findDecrypted(id)
	if oldErr == nil && (old.IP != m.IP || old.Port != m.Port) {
		// 留空的密钥会沿用原值并发往新地址：地址变化时必须重新填写
		if old.AccountType == m.AccountType {
			if m.Password == "" && hasSecret(old.Password) {
				return errors.New("网关地址已变更，请重新填写密码")
			}
			if m.PrivateKey == "" && hasSecret(old.PrivateKey) {
				return errors.New("网关地址已变更，请重新填写私钥")
			}
		}
		// 网关地址变了：清除记录的主机密钥，下次连接重新记录
		_ = KnownHostService.Reset(ctx, term.GatewayHostKeyID(id))
	}
	if err := r.Encrypt(m, config.GlobalCfg.EncryptionPassword); err != nil {
		return err
	}
	if err := repository.GatewayRepository.UpdateById(ctx, m, id); err != nil {
		return err
	}
	// 只改名称等不影响连接的字段时不重载：重载会断开经该网关的全部在线会话
	if updated, err := r.findDecrypted(id); err == nil && oldErr == nil && sameConnection(old, updated) {
		return nil
	}
	return r.reloadFromDB(id)
}

func sameConnection(a, b *model.AccessGateway) bool {
	return a.GatewayType == b.GatewayType && a.IP == b.IP && a.Port == b.Port && a.AccountType == b.AccountType &&
		a.Username == b.Username && a.Password == b.Password && a.PrivateKey == b.PrivateKey && a.Passphrase == b.Passphrase
}

// findDecrypted 网关 ID 来自已按组织校验过的资产、会话或任务，这里不再按组织过滤
func (r gatewayService) findDecrypted(id string) (*model.AccessGateway, error) {
	m, err := repository.GatewayRepository.FindById(orgctx.Background(), id)
	if err != nil {
		return nil, err
	}
	if err := r.Decrypt(&m, config.GlobalCfg.EncryptionPassword); err != nil {
		return nil, err
	}
	return &m, nil
}

func (r gatewayService) reloadFromDB(id string) error {
	m, err := r.findDecrypted(id)
	if err != nil {
		return err
	}
	r.ReLoad(m)
	return nil
}

// GetGatewayById 所有经网关的连接（图形/字符会话、SSH 服务、资产探测、计划任务）都从这里取网关
func (r gatewayService) GetGatewayById(accessGatewayId string) (g *gateway.Gateway, err error) {
	g = gateway.GlobalGatewayManager.GetById(accessGatewayId)
	if g == nil {
		m, err := r.findDecrypted(accessGatewayId)
		if err != nil {
			return nil, err
		}
		g = gateway.GlobalGatewayManager.GetOrAdd(m)
	}
	return g, nil
}

func (r gatewayService) LoadAll() error {
	gateways, err := repository.GatewayRepository.FindAll(orgctx.Background())
	if err != nil {
		return err
	}
	for i := range gateways {
		if err := r.Decrypt(&gateways[i], config.GlobalCfg.EncryptionPassword); err != nil {
			return err
		}
		r.ReLoad(&gateways[i])
	}
	return nil
}

// ReLoad 换上新配置并断开旧网关。不能先删除再登记：关闭旧网关可能要等它拨号结束，
// 期间的连接会另外登记一个网关，随后又被这里关掉
func (r gatewayService) ReLoad(m *model.AccessGateway) *gateway.Gateway {
	return gateway.GlobalGatewayManager.Add(m)
}

func (r gatewayService) DisconnectById(id string) {
	gateway.GlobalGatewayManager.Del(id)
}
