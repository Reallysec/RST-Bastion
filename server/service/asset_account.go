// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"strings"
	"sync"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/config"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

var AssetAccountService = new(assetAccountService)

type assetAccountService struct {
	baseService
}

func accountSecrets(a *model.AssetAccount) []*string {
	return []*string{&a.Password, &a.PrivateKey, &a.Passphrase}
}

func (s assetAccountService) Encrypt(a *model.AssetAccount, key []byte) error {
	for _, p := range accountSecrets(a) {
		if isSecret(*p) {
			v, err := utils.EncryptString(*p, key)
			if err != nil {
				return err
			}
			*p = v
		}
	}
	a.Encrypted = true
	return nil
}

func (s assetAccountService) Decrypt(a *model.AssetAccount, key []byte) error {
	if !a.Encrypted {
		return nil
	}
	for _, p := range accountSecrets(a) {
		if isSecret(*p) {
			v, err := utils.DecryptString(*p, key)
			if err != nil {
				return err
			}
			*p = v
		}
	}
	a.Encrypted = false
	return nil
}

// checkCredentialUse 绑定凭证即可让服务器把凭证明文发往资产地址：只有凭证的创建者和超级管理员可以绑定
func checkCredentialUse(ctx context.Context, actorId, credentialId string) error {
	credential, err := repository.CredentialRepository.FindById(ctx, credentialId)
	if err != nil {
		return errors.New("授权凭证不存在")
	}
	if !UserService.IsSuperAdmin(actorId) && credential.Owner != actorId {
		return errors.New("只有授权凭证的创建者或超级管理员可以把它绑定到资产，或修改已绑定资产的地址")
	}
	return nil
}

// normalize 按账号类型清理无关字段，空值存为 "-"（与资产一致）
func normalizeAccount(a *model.AssetAccount) error {
	a.Name = strings.TrimSpace(a.Name)
	a.Username = strings.TrimSpace(a.Username)
	if a.Name == "" {
		a.Name = a.Username
	}
	if a.Name == "" {
		return errors.New("请填写账号名称")
	}
	dash := func(p *string) {
		if *p == "" {
			*p = "-"
		}
	}
	switch a.AccountType {
	case "custom":
		if a.Username == "" {
			return errors.New("请填写用户名")
		}
		a.PrivateKey, a.Passphrase, a.CredentialId = "-", "-", ""
		dash(&a.Password)
	case "private-key":
		if a.Username == "" {
			return errors.New("请填写用户名")
		}
		a.Password, a.CredentialId = "-", ""
		dash(&a.PrivateKey)
		dash(&a.Passphrase)
	case "credential":
		if a.CredentialId == "" {
			return errors.New("请选择授权凭证")
		}
		a.Username, a.Password, a.PrivateKey, a.Passphrase = "-", "-", "-", "-"
	default:
		return errors.New("未知的账号类型")
	}
	return nil
}

func maskAccount(a model.AssetAccount) map[string]interface{} {
	return map[string]interface{}{
		"id":            a.ID,
		"assetId":       a.AssetId,
		"name":          a.Name,
		"accountType":   a.AccountType,
		"username":      a.Username,
		"credentialId":  a.CredentialId,
		"description":   a.Description,
		"passwordSet":   isSecret(a.Password),
		"privateKeySet": isSecret(a.PrivateKey),
		"created":       a.Created,
		"templateId":    a.TemplateId,
		"source":        a.Source,
		"privileged":    a.Privileged,
		"unmanaged":     a.Unmanaged,
		"pushStatus":    a.PushStatus,
		"pushedAt":      a.PushedAt,
		"rotateStatus":  a.RotateStatus,
		"rotatedAt":     a.RotatedAt,
	}
}

// List 资产的其他账号（不含密钥）
func (s assetAccountService) List(ctx context.Context, assetId string) ([]map[string]interface{}, error) {
	items, err := repository.AssetAccountRepository.FindByAssetId(ctx, assetId)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]interface{}, 0, len(items))
	for _, it := range items {
		out = append(out, maskAccount(it))
	}
	return out, nil
}

// requireAllAssets 修改特权标记、模板账号的密钥要求能访问全部资产：特权账号用来执行推送和改密，
// 模板账号会被批量推送到目标主机，只有资产编辑权限的人不能借此在目标上开出自己知道密码的特权账号
func requireAllAssets(ctx context.Context, actorId, msg string) error {
	if UserService.IsSuperAdmin(actorId) {
		return nil
	}
	user, err := repository.UserRepository.FindById(ctx, actorId)
	if err != nil || !UserService.CanAccessAllAssets(ctx, &user) {
		return errors.New(msg)
	}
	return nil
}

// clearLifecycle 账号的模板关联、来源、托管和推送状态由系统维护，不接受客户端提交的值
func clearLifecycle(a *model.AssetAccount) {
	a.TemplateId, a.Source, a.Unmanaged = "", "", false
	a.PushStatus, a.PushedAt, a.RotateStatus, a.RotatedAt = "", common.JsonTime{}, "", common.JsonTime{}
}

func (s assetAccountService) Create(ctx context.Context, actorId, assetId string, a *model.AssetAccount) error {
	if _, err := repository.AssetRepository.FindById(ctx, assetId); err != nil {
		return errors.New("资产不存在")
	}
	clearLifecycle(a)
	if err := normalizeAccount(a); err != nil {
		return err
	}
	if a.AccountType == "credential" {
		// 引用凭证的账号不能推送、改密，也不作为执行变更的特权账号
		a.Privileged = false
		if err := checkCredentialUse(ctx, actorId, a.CredentialId); err != nil {
			return err
		}
	}
	if a.Privileged {
		if err := requireAllAssets(ctx, actorId, "只有能访问全部资产的管理员可以添加特权账号"); err != nil {
			return err
		}
	}
	a.ID = utils.UUID()
	a.AssetId = assetId
	a.Created = common.NowJsonTime()
	if err := s.Encrypt(a, config.GlobalCfg.EncryptionPassword); err != nil {
		return err
	}
	return repository.AssetAccountRepository.Create(ctx, a)
}

var accountLocks sync.Map

// lockAccount 同一账号的推送、改密、模板应用、编辑串行执行（手动与计划任务可能同时触发）
func lockAccount(id string) func() {
	v, _ := accountLocks.LoadOrStore(id, &sync.Mutex{})
	m := v.(*sync.Mutex)
	m.Lock()
	return m.Unlock
}

// Update 密钥留空表示保持原值（账号类型不变时）。与推送、改密互斥，密钥没变时不写密钥列
func (s assetAccountService) Update(ctx context.Context, actorId, assetId, id string, a *model.AssetAccount) error {
	defer lockAccount(id)()
	old, err := repository.AssetAccountRepository.FindById(ctx, id)
	if err != nil || old.AssetId != assetId {
		return errors.New("账号不存在")
	}
	if err := s.Decrypt(&old, config.GlobalCfg.EncryptionPassword); err != nil {
		return err
	}
	clearLifecycle(a)
	if old.AccountType == a.AccountType {
		if a.Password == "" {
			a.Password = old.Password
		}
		if a.PrivateKey == "" {
			a.PrivateKey = old.PrivateKey
		}
		if a.Passphrase == "" {
			a.Passphrase = old.Passphrase
		}
	}
	// 从发现导入的未托管账号：填写了密钥（或改为引用凭证）后转为托管
	a.Unmanaged = old.Unmanaged && !isSecret(a.Password) && !isSecret(a.PrivateKey) && a.AccountType != "credential"
	if err := normalizeAccount(a); err != nil {
		return err
	}
	if a.AccountType == "credential" {
		a.Privileged = false
		if old.AccountType != "credential" || old.CredentialId != a.CredentialId {
			if err := checkCredentialUse(ctx, actorId, a.CredentialId); err != nil {
				return err
			}
		}
	}
	secretChanged := a.AccountType != old.AccountType || a.Password != old.Password || a.PrivateKey != old.PrivateKey ||
		a.Passphrase != old.Passphrase || a.CredentialId != old.CredentialId
	if a.Privileged != old.Privileged {
		if err := requireAllAssets(ctx, actorId, "只有能访问全部资产的管理员可以修改账号的特权标记"); err != nil {
			return err
		}
	}
	if old.TemplateId != "" && secretChanged {
		if err := requireAllAssets(ctx, actorId, "只有能访问全部资产的管理员可以修改模板账号的密钥"); err != nil {
			return err
		}
	}
	a.ID, a.AssetId = id, assetId
	if !secretChanged {
		return repository.AssetAccountRepository.UpdateMeta(ctx, a)
	}
	if err := s.Encrypt(a, config.GlobalCfg.EncryptionPassword); err != nil {
		return err
	}
	return repository.AssetAccountRepository.Update(ctx, a)
}

func (s assetAccountService) Delete(ctx context.Context, assetId, id string) error {
	old, err := repository.AssetAccountRepository.FindById(ctx, id)
	if err != nil || old.AssetId != assetId {
		return errors.New("账号不存在")
	}
	return repository.AssetAccountRepository.DeleteById(ctx, id)
}

// loginOf 返回账号的登录信息（密钥保持密文），类型为凭证时取凭证里的
func loginOf(ctx context.Context, accountType, username, password, privateKey, passphrase, credentialId string) (u, p, k, pp string, err error) {
	if accountType != "credential" {
		return username, password, privateKey, passphrase, nil
	}
	credential, err := repository.CredentialRepository.FindById(ctx, credentialId)
	if err != nil {
		return "", "", "", "", errors.New("账号引用的授权凭证不存在")
	}
	if credential.Type == nt.Custom {
		return credential.Username, credential.Password, "-", "-", nil
	}
	return credential.Username, "-", credential.PrivateKey, credential.Passphrase, nil
}

// Login 接入时使用的账号：accountId 为空表示资产的默认账号。返回的密钥为密文（会话里同样存密文）
type Login struct {
	AccountId  string
	Username   string
	Password   string
	PrivateKey string
	Passphrase string
}

func (s assetAccountService) Resolve(ctx context.Context, asset *model.Asset, accountId string) (*Login, error) {
	if accountId == "" {
		u, p, k, pp, err := loginOf(ctx, asset.AccountType, asset.Username, asset.Password, asset.PrivateKey, asset.Passphrase, asset.CredentialId)
		if err != nil {
			return nil, err
		}
		return &Login{Username: u, Password: p, PrivateKey: k, Passphrase: pp}, nil
	}
	a, err := repository.AssetAccountRepository.FindById(ctx, accountId)
	if err != nil || a.AssetId != asset.ID {
		return nil, errors.New("账号不存在")
	}
	u, p, k, pp, err := loginOf(ctx, a.AccountType, a.Username, a.Password, a.PrivateKey, a.Passphrase, a.CredentialId)
	if err != nil {
		return nil, err
	}
	return &Login{AccountId: a.ID, Username: u, Password: p, PrivateKey: k, Passphrase: pp}, nil
}

// AccountAllowed 授权是否允许使用该登录用户名（授权未限定账号时全部允许）
func AccountAllowed(authorised *model.Authorised, username string) bool {
	if authorised == nil || strings.TrimSpace(authorised.Accounts) == "" {
		return true
	}
	for _, name := range strings.Split(authorised.Accounts, ",") {
		if strings.TrimSpace(name) == username {
			return true
		}
	}
	return false
}

// Options 用户可在该资产上选择的账号。能接入全部资产的用户看到全部账号；
// 其余用户只看到授权限定的账号（按登录用户名匹配）
func (s assetAccountService) Options(ctx context.Context, user *model.User, asset *model.Asset) ([]model.AccountOption, error) {
	// 多条授权（长期授权、工单授权等）允许的账号取并集
	allowed := func(string) bool { return true }
	if !UserService.CanAccessAllAssets(ctx, user) {
		candidates, err := AuthorisedService.AuthorisedCandidates(ctx, user.ID, asset.ID)
		if err != nil {
			return nil, err
		}
		if len(candidates) == 0 {
			return nil, errors.New("您没有权限访问此资产")
		}
		allowed = func(username string) bool { return PickAuthorised(candidates, username) != nil }
	}
	var out []model.AccountOption
	if l, err := s.Resolve(ctx, asset, ""); err == nil && allowed(l.Username) {
		out = append(out, model.AccountOption{ID: "", Name: "默认账号", Username: l.Username})
	}
	items, err := repository.AssetAccountRepository.FindByAssetId(ctx, asset.ID)
	if err != nil {
		return nil, err
	}
	for _, it := range items {
		l, err := s.Resolve(ctx, asset, it.ID)
		if err != nil || !allowed(l.Username) {
			continue
		}
		out = append(out, model.AccountOption{ID: it.ID, Name: it.Name, Username: l.Username})
	}
	if out == nil {
		out = make([]model.AccountOption, 0)
	}
	return out, nil
}
