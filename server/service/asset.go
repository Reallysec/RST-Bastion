// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"next-terminal/server/common/guacamole"
	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"strconv"
	"time"

	"golang.org/x/net/proxy"

	"next-terminal/server/common"
	"next-terminal/server/common/term"
	"next-terminal/server/config"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

var AssetService = new(assetService)

type assetService struct {
	baseService
}

func (s assetService) EncryptAll() error {
	ctx := orgctx.Background() // 启动时对全部组织执行
	items, err := repository.AssetRepository.FindAll(ctx)
	if err != nil {
		return err
	}
	for i := range items {
		item := items[i]
		if item.Encrypted {
			continue
		}
		if err := s.Encrypt(&item, config.GlobalCfg.EncryptionPassword); err != nil {
			return err
		}
		if err := repository.AssetRepository.UpdateById(ctx, &item, item.ID); err != nil {
			return err
		}
	}
	return nil
}

func (s assetService) Decrypt(item *model.Asset, password []byte) error {
	if item.Encrypted {
		if item.Password != "" && item.Password != "-" {
			decrypted, err := utils.DecryptString(item.Password, password)
			if err != nil {
				return err
			}
			item.Password = decrypted
		}
		if item.PrivateKey != "" && item.PrivateKey != "-" {
			decrypted, err := utils.DecryptString(item.PrivateKey, password)
			if err != nil {
				return err
			}
			item.PrivateKey = decrypted
		}
		if item.Passphrase != "" && item.Passphrase != "-" {
			decrypted, err := utils.DecryptString(item.Passphrase, password)
			if err != nil {
				return err
			}
			item.Passphrase = decrypted
		}
	}
	return nil
}

func (s assetService) Encrypt(item *model.Asset, password []byte) error {
	if item.Password != "" && item.Password != "-" {
		encrypted, err := utils.EncryptString(item.Password, password)
		if err != nil {
			return err
		}
		item.Password = encrypted
	}
	if item.PrivateKey != "" && item.PrivateKey != "-" {
		encrypted, err := utils.EncryptString(item.PrivateKey, password)
		if err != nil {
			return err
		}
		item.PrivateKey = encrypted
	}
	if item.Passphrase != "" && item.Passphrase != "-" {
		encrypted, err := utils.EncryptString(item.Passphrase, password)
		if err != nil {
			return err
		}
		item.Passphrase = encrypted
	}
	item.Encrypted = true
	return nil
}

func (s assetService) FindByIdAndDecrypt(c context.Context, id string) (model.Asset, error) {
	asset, err := repository.AssetRepository.FindById(c, id)
	if err != nil {
		return model.Asset{}, err
	}
	if err := s.Decrypt(&asset, config.GlobalCfg.EncryptionPassword); err != nil {
		return model.Asset{}, err
	}
	return asset, nil
}

func (s assetService) CheckStatus(asset *model.Asset, ip string, port int) (bool, error) {
	// 计划任务里没有请求上下文：在资产自己的组织内读取（docs/MULTI_ORG.md）
	attributes, err := repository.AssetRepository.FindAssetAttrMapByAssetId(orgctx.WithOrg(context.Background(), asset.OrgId), asset.ID)
	if err != nil {
		return false, err
	}

	if "true" == attributes[nt.SocksProxyEnable] {
		socks5 := fmt.Sprintf("%s:%s", attributes[nt.SocksProxyHost], attributes[nt.SocksProxyPort])
		auth := &proxy.Auth{
			User:     attributes[nt.SocksProxyUsername],
			Password: attributes[nt.SocksProxyPassword],
		}
		dailer, err := proxy.SOCKS5("tcp", socks5, auth, &net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 15 * time.Second,
		})
		if err != nil {
			return false, err
		}

		target := fmt.Sprintf("%s:%s", ip, strconv.Itoa(port))
		c, err := dailer.Dial("tcp", target)
		if err != nil {
			return false, err
		}
		defer c.Close()
		return true, nil
	} else {
		accessGatewayId := asset.AccessGatewayId
		if accessGatewayId != "" && accessGatewayId != "-" {
			g, err := GatewayService.GetGatewayById(accessGatewayId)
			if err != nil {
				return false, err
			}

			// 经网关直接拨号目标：对本地隧道端口探测总会成功
			if err := g.Probe(ip, port, 15*time.Second); err != nil {
				return false, err
			}
			return true, nil
		}

		return utils.Tcping(ip, port)
	}
}

func (s assetService) Create(ctx context.Context, m maps.Map) (*model.Asset, error) {

	data, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	var item model.Asset
	if err := json.Unmarshal(data, &item); err != nil {
		return nil, err
	}

	item.ID = utils.UUID()
	item.Created = common.NowJsonTime()
	item.Active = true
	if item.AccountType == "" {
		item.AccountType = "custom"
	}

	err = s.Transaction(ctx, func(ctx context.Context) error {
		if err := s.Encrypt(&item, config.GlobalCfg.EncryptionPassword); err != nil {
			return err
		}
		if err := repository.AssetRepository.Create(ctx, &item); err != nil {
			return err
		}

		if err := repository.AssetRepository.UpdateAttributes(ctx, item.ID, item.Protocol, m); err != nil {
			return err
		}
		return setAssetNodes(ctx, item.ID, m)
	})
	if err == nil {
		// 应用绑定到该资产所属节点的账号模板（之后加入节点的资产同样生效）
		assetSaved(ctx, item.ID)
	}
	return &item, err
}

// setAssetNodes 按请求里的 nodeIds 设置资产所属节点；请求没有该字段时不改动
func setAssetNodes(ctx context.Context, assetId string, m maps.Map) error {
	raw, ok := m["nodeIds"].([]interface{})
	if !ok {
		return nil
	}
	var ids []string
	for _, v := range raw {
		if s, ok := v.(string); ok && s != "" {
			ids = append(ids, s)
		}
	}
	ids, err := AssetNodeService.ValidNodeIds(ctx, ids)
	if err != nil {
		return err
	}
	return repository.AssetNodeRepository.SetAssetNodes(ctx, assetId, ids)
}

func (s assetService) DeleteById(ctx context.Context, id string) error {
	// 先在当前组织内确认资产存在：属性、节点关系等子表不按组织过滤
	if _, err := repository.AssetRepository.FindById(ctx, id); err != nil {
		return err
	}
	_ = KnownHostService.Reset(context.Background(), term.AssetHostKeyID(id))
	return s.Transaction(ctx, func(c context.Context) error {
		// 删除资产
		if err := repository.AssetRepository.DeleteById(c, id); err != nil {
			return err
		}
		if err := repository.AssetNodeRepository.DeleteRefsByAssetId(c, id); err != nil {
			return err
		}
		// 删除资产上的其他账号
		if err := repository.AssetAccountRepository.DeleteByAssetId(c, id); err != nil {
			return err
		}
		if err := repository.AccountTemplateRepository.DeleteTargetsByTargetIds(c, "asset", []string{id}); err != nil {
			return err
		}
		if err := repository.DiscoveredAccountRepository.DeleteByAssetId(c, id); err != nil {
			return err
		}
		// 删除资产属性
		if err := repository.AssetRepository.DeleteAttrByAssetId(c, id); err != nil {
			return err
		}
		// 删除资产与用户的关系
		if err := repository.AuthorisedRepository.DeleteByAssetId(c, id); err != nil {
			return err
		}
		return nil
	})
}

func (s assetService) UpdateById(ctx context.Context, id string, m maps.Map) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	var item model.Asset
	if err := json.Unmarshal(data, &item); err != nil {
		return err
	}

	// 所有者只能经「更改所有者」接口修改
	item.Owner = ""

	// 接口不再向前端返回密钥类字段，编辑时留空表示保持原值
	existing, existErr := s.FindByIdAndDecrypt(ctx, id)
	// 不在当前组织（或不存在）：属性等子表不按组织过滤，必须在这里中止
	if existErr != nil {
		return existErr
	}
	if item.AccountType, err = resolveAccountType(item.AccountType, &existing); err != nil {
		return err
	}
	if existing.AccountType == "" {
		existing.AccountType, _ = resolveAccountType("", &existing)
	}
	moved := addressChanged(&existing, &item)
	if moved {
		// 沿用原密码会把它发往新地址：必须重新填写
		if existing.AccountType == item.AccountType {
			if item.AccountType == "custom" && item.Password == "" && hasSecret(existing.Password) {
				return errors.New("连接地址已变更，请重新填写密码")
			}
			if item.AccountType == "private-key" && item.PrivateKey == "" && hasSecret(existing.PrivateKey) {
				return errors.New("连接地址已变更，请重新填写私钥")
			}
		}
	}
	if existErr == nil && existing.AccountType == item.AccountType && !moved {
		if item.Password == "" {
			item.Password = existing.Password
		}
		if item.PrivateKey == "" {
			item.PrivateKey = existing.PrivateKey
		}
		if item.Passphrase == "" {
			item.Passphrase = existing.Passphrase
		}
	}

	switch item.AccountType {
	case "credential":
		item.Username = "-"
		item.Password = "-"
		item.PrivateKey = "-"
		item.Passphrase = "-"
	case "private-key":
		item.Password = "-"
		item.CredentialId = "-"
		if len(item.Username) == 0 {
			item.Username = "-"
		}
		// 走到这里仍为空表示不沿用：零值不会写入数据库，留空会残留以前的私钥
		if len(item.PrivateKey) == 0 {
			item.PrivateKey = "-"
		}
		if len(item.Passphrase) == 0 {
			item.Passphrase = "-"
		}
	case "custom":
		normalizeCustomAccount(&item)
	}

	if len(item.Tags) == 0 {
		item.Tags = "-"
	}

	if item.Description == "" {
		item.Description = "-"
	}

	if item.AccessGatewayId == "" {
		item.AccessGatewayId = "-"
	}

	if err := s.Encrypt(&item, config.GlobalCfg.EncryptionPassword); err != nil {
		return err
	}

	// 属性会整体重建，密钥类属性留空时沿用原值。读取（解密）失败时中止，否则重建会清掉原有的密钥类属性
	attrs, err := repository.AssetRepository.FindAssetAttrMapByAssetId(ctx, id)
	if err != nil {
		return err
	}
	for _, name := range nt.SecretAttributeNames {
		if v, _ := m[name].(string); v == "" && attrs[name] != "" {
			if moved {
				return fmt.Errorf("连接地址已变更，请重新填写 %s", name)
			}
			m[name] = attrs[name]
		}
	}
	// RDP 证书指纹：请求里没有这个字段时沿用原值（表单打开之后首次连接才记录的指纹，不会因保存表单被清掉）；
	// 显式提交空字符串表示清空，下次连接重新记录。连接地址变了时不沿用（记录的是原来那台服务器的证书）
	if _, ok := m[guacamole.CertFingerprints]; !ok && !moved && attrs[guacamole.CertFingerprints] != "" {
		m[guacamole.CertFingerprints] = attrs[guacamole.CertFingerprints]
	}

	err = s.Transaction(ctx, func(ctx context.Context) error {
		if err := repository.AssetRepository.UpdateById(ctx, &item, id); err != nil {
			return err
		}
		if err := repository.AssetRepository.UpdateAttributes(ctx, id, item.Protocol, m); err != nil {
			return err
		}
		return setAssetNodes(ctx, id, m)
	})
	if err == nil {
		if moved {
			// 目标地址变了：清除记录的主机密钥，下次连接重新记录。保存被拒绝时不能清除
			_ = KnownHostService.Reset(context.Background(), term.AssetHostKeyID(id))
		}
		// 节点或协议可能变了：应用绑定到所属节点的账号模板
		assetSaved(orgctx.Detach(ctx), id)
	}
	return err
}

func (s assetService) FixSshMode() error {
	return repository.AssetRepository.UpdateAttrs(context.Background(), "ssh-mode", "naive", nt.Native)
}

// addressChanged 判断资产的连接目标是否变化（地址、端口、网关或协议）。
func addressChanged(existing *model.Asset, item *model.Asset) bool {
	gw := func(id string) string {
		if id == "-" {
			return ""
		}
		return id
	}
	return existing.IP != item.IP || existing.Port != item.Port ||
		gw(existing.AccessGatewayId) != gw(item.AccessGatewayId) || existing.Protocol != item.Protocol
}

func hasSecret(v string) bool {
	return v != "" && v != "-"
}

// CheckBindings 校验新建或编辑资产时引用的授权凭证、接入网关和映射空间。existing 为 nil 表示新建。
// 绑定凭证即可让服务器把凭证明文发往资产地址：只有凭证的创建者和超级管理员可以把凭证绑定到资产，
// 或修改已绑定凭证的资产的连接目标。
func (s assetService) CheckBindings(ctx context.Context, actorId string, m maps.Map, existing *model.Asset) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	var item model.Asset
	if err := json.Unmarshal(data, &item); err != nil {
		return err
	}
	superAdmin := UserService.IsSuperAdmin(actorId)

	if item.AccountType, err = resolveAccountType(item.AccountType, existing); err != nil {
		return err
	}
	if item.AccountType == "credential" {
		// 没有提交凭证时保存后仍是原来的凭证
		if item.CredentialId == "" && existing != nil && existing.AccountType == "credential" {
			item.CredentialId = existing.CredentialId
		}
		rebind := existing == nil || existing.AccountType != "credential" ||
			existing.CredentialId != item.CredentialId || addressChanged(existing, &item)
		if rebind {
			if err := checkCredentialUse(ctx, actorId, item.CredentialId); err != nil {
				return err
			}
		}
	}

	// 资产上的其他账号也会随地址变更把密码发往新地址：有其他账号时只有超级管理员能改连接目标
	if existing != nil && !superAdmin && addressChanged(existing, &item) {
		if accounts, err := repository.AssetAccountRepository.FindByAssetId(ctx, existing.ID); err == nil && len(accounts) > 0 {
			return fmt.Errorf("该资产还有 %d 个其他账号，只有超级管理员可以修改它的连接地址", len(accounts))
		}
	}

	if gw := item.AccessGatewayId; gw != "" && gw != "-" {
		if _, err := repository.GatewayRepository.FindById(ctx, gw); err != nil {
			return errors.New("接入网关不存在")
		}
	}

	if enable := fmt.Sprint(m[guacamole.EnableDrive]); enable == "true" {
		drive, _ := m[guacamole.DrivePath].(string)
		if drive != "" && drive != "-" {
			old := ""
			if existing != nil {
				if attrs, err := repository.AssetRepository.FindAssetAttrMapByAssetId(ctx, existing.ID); err == nil {
					old = attrs[guacamole.DrivePath]
				}
			}
			if drive != old {
				if _, err := StorageService.storageRoot(drive); err != nil {
					return errors.New("映射空间不存在")
				}
				storage, err := repository.StorageRepository.FindById(ctx, drive)
				if err != nil {
					return errors.New("映射空间不存在")
				}
				if !superAdmin && storage.Owner != actorId && !storage.IsShare {
					return errors.New("只能映射自己的或已共享的存储空间")
				}
			}
		}
	}
	return nil
}
