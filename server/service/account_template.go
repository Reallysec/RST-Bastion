// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"

	"next-terminal/server/model"
	"next-terminal/server/utils"
)

// 账号模板：定义一类账号（用户名、密钥类型与生成策略、特权、适用协议），应用到资产或节点后批量创建、更新资产账号。
// 模板的管理与应用在企业版；这里是两个版本都要用的部分：备份恢复与更换加密密钥时的加解密和校验。
// 绑定到节点的模板对之后加入该节点（含子节点）的资产同样生效（见 ApplyForAsset）。

var AccountTemplateService = new(accountTemplateService)

type accountTemplateService struct {
	baseService
}

// templateUsernamePattern 与 Linux 推送的要求一致（Windows 用户名不区分大小写，同样适用）
var templateUsernamePattern = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

var templateProtocols = []string{"ssh", "rdp", "vnc", "telnet"}

func templateSecrets(t *model.AccountTemplate) []*string {
	return []*string{&t.Password, &t.PrivateKey, &t.Passphrase}
}

func (s accountTemplateService) Encrypt(t *model.AccountTemplate, key []byte) error {
	for _, p := range templateSecrets(t) {
		if isSecret(*p) {
			v, err := utils.EncryptString(*p, key)
			if err != nil {
				return err
			}
			*p = v
		}
	}
	t.Encrypted = true
	return nil
}

func (s accountTemplateService) Decrypt(t *model.AccountTemplate, key []byte) error {
	if !t.Encrypted {
		return nil
	}
	for _, p := range templateSecrets(t) {
		if isSecret(*p) {
			v, err := utils.DecryptString(*p, key)
			if err != nil {
				return err
			}
			*p = v
		}
	}
	t.Encrypted = false
	return nil
}

// normalizeTemplate 校验模板，清理与密钥策略无关的字段（空值存为 "-"）
func normalizeTemplate(t *model.AccountTemplate) error {
	t.Name = strings.TrimSpace(t.Name)
	t.Username = strings.TrimSpace(t.Username)
	if t.Name == "" {
		t.Name = t.Username
	}
	if t.Name == "" {
		return errors.New("请填写模板名称")
	}
	if !templateUsernamePattern.MatchString(t.Username) {
		return errors.New("用户名只能包含小写字母、数字、下划线、点和短横线，以小写字母或下划线开头，最长 32 个字符")
	}
	switch t.SecretType {
	case model.SecretTypePassword, model.SecretTypeSSHKey:
	default:
		return errors.New("未知的密钥类型")
	}
	switch t.SecretPolicy {
	case model.SecretPolicyRandom, model.SecretPolicyFixed:
	default:
		return errors.New("未知的密钥策略")
	}
	length, charset, err := normalizePasswordPolicy(t.PasswordLength, t.PasswordCharset)
	if err != nil {
		return err
	}
	t.PasswordLength, t.PasswordCharset = length, charset

	var protocols []string
	for _, p := range strings.Split(t.Protocols, ",") {
		p = strings.TrimSpace(p)
		if p == "" || slices.Contains(protocols, p) {
			continue
		}
		if !slices.Contains(templateProtocols, p) {
			return errors.New("不支持的协议：" + p)
		}
		protocols = append(protocols, p)
	}
	if len(protocols) == 0 {
		protocols = []string{"ssh"}
	}
	if t.SecretType == model.SecretTypeSSHKey && !slices.Equal(protocols, []string{"ssh"}) {
		return errors.New("密钥账号只适用于 SSH 资产")
	}
	t.Protocols = strings.Join(protocols, ",")

	dash := func(p *string) {
		if *p == "" {
			*p = "-"
		}
	}
	if t.SecretPolicy == model.SecretPolicyRandom {
		t.Password, t.PrivateKey, t.Passphrase = "-", "-", "-"
		return nil
	}
	if t.SecretType == model.SecretTypePassword {
		// 固定密码在所有资产上相同：资产加入节点时自动推送，会把它发给任何人新建、指向任意主机的资产
		if t.AutoPush {
			return errors.New("固定密码的模板不能自动推送，请改用随机密码或关闭自动推送")
		}
		if !isSecret(t.Password) {
			return errors.New("请填写固定密码")
		}
		if strings.ContainsAny(t.Password, "\r\n") {
			return errors.New("密码不能包含换行")
		}
		t.PrivateKey, t.Passphrase = "-", "-"
		return nil
	}
	if !isSecret(t.PrivateKey) {
		return errors.New("请填写固定私钥")
	}
	if _, err := PublicKeyOf(t.PrivateKey, t.Passphrase); err != nil {
		return err
	}
	t.Password = "-"
	dash(&t.Passphrase)
	return nil
}

// assetSavedHook 资产新建或修改后的处理，由企业版登记（应用账号模板），只能在 init 阶段设置
var assetSavedHook func(ctx context.Context, assetId string)

func assetSaved(ctx context.Context, assetId string) {
	if skip, _ := ctx.Value(skipTemplateApplyKey{}).(bool); skip || assetSavedHook == nil {
		return
	}
	assetSavedHook(ctx, assetId)
}

type skipTemplateApplyKey struct{}

// WithoutTemplateApply 在这个上下文里新建、修改资产时不应用账号模板（备份恢复在事务里批量写入资产）
func WithoutTemplateApply(ctx context.Context) context.Context {
	return context.WithValue(ctx, skipTemplateApplyKey{}, true)
}
