// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"next-terminal/server/common/orgctx"
	"next-terminal/server/config"
	"next-terminal/server/log"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

const (
	KeySourceConfig        = "config"
	KeySourceFile          = "file"
	KeySourceLegacyDefault = "legacy-default"
)

// EncryptionKeySource 记录当前密钥来源，供密钥轮换时决定是否回写密钥文件。
var EncryptionKeySource string

// encryptedSamples 返回数据库中已加密的密文：凭证、资产、网关、在线授权会话各取一个。
// 原实现只看凭证和资产，只有网关密文时会被当成全新安装而生成新密钥，随后连接网关解密失败、启动崩溃。
func encryptedSamples() ([]string, error) {
	var samples []string
	first := func(values ...string) {
		for _, v := range values {
			if isSecret(v) {
				samples = append(samples, v)
				return
			}
		}
	}
	credentials, err := repository.CredentialRepository.FindAll(orgctx.Background())
	if err != nil {
		return nil, err
	}
	for _, c := range credentials {
		if c.Encrypted && (isSecret(c.Password) || isSecret(c.PrivateKey) || isSecret(c.Passphrase)) {
			first(c.Password, c.PrivateKey, c.Passphrase)
			break
		}
	}
	assets, err := repository.AssetRepository.FindAll(orgctx.Background())
	if err != nil {
		return nil, err
	}
	for _, a := range assets {
		if a.Encrypted && (isSecret(a.Password) || isSecret(a.PrivateKey) || isSecret(a.Passphrase)) {
			first(a.Password, a.PrivateKey, a.Passphrase)
			break
		}
	}
	gateways, err := repository.GatewayRepository.FindAll(orgctx.Background())
	if err != nil {
		return nil, err
	}
gatewayLoop:
	for _, g := range gateways {
		for _, v := range []string{g.Password, g.PrivateKey, g.Passphrase} {
			if strings.HasPrefix(v, "v2:") {
				samples = append(samples, v)
				break gatewayLoop
			}
		}
	}
	if accounts, err := repository.AssetAccountRepository.FindAll(orgctx.Background()); err == nil {
		for _, a := range accounts {
			if a.Encrypted && (isSecret(a.Password) || isSecret(a.PrivateKey) || isSecret(a.Passphrase)) {
				first(a.Password, a.PrivateKey, a.Passphrase)
				break
			}
		}
	}
	if templates, err := repository.AccountTemplateRepository.FindAll(orgctx.Background()); err == nil {
		for _, t := range templates {
			if t.Encrypted && (isSecret(t.Password) || isSecret(t.PrivateKey) || isSecret(t.Passphrase)) {
				first(t.Password, t.PrivateKey, t.Passphrase)
				break
			}
		}
	}
	if st, err := repository.LicenseStateRepository.Get(orgctx.Background()); err == nil {
		first(st.SessionSecret)
	}
	if o, err := repository.ObjectStorageRepository.FindConfig(orgctx.Background()); err == nil {
		first(o.AccessKey, o.SecretKey)
	}
	for _, name := range EncryptedPropertyNames() {
		if p, err := repository.PropertyRepository.FindByName(orgctx.Background(), name); err == nil && strings.HasPrefix(p.Value, "v2:") {
			samples = append(samples, p.Value)
			break
		}
	}
	if attrs, err := repository.AssetRepository.FindSecretAttributes(orgctx.Background()); err == nil {
		for _, a := range attrs {
			if strings.HasPrefix(a.Value, "v2:") {
				samples = append(samples, a.Value)
				break
			}
		}
	}
	return samples, nil
}

func isSecret(s string) bool { return s != "" && s != "-" }

// keyMatches 用密钥试解密样本：任何一个能解开即认为密钥正确（个别损坏的记录不阻止启动），
// 全部解不开说明密钥文件丢失或被替换，继续运行会把新密文和无法解密的旧数据混在一起。
func keyMatches(key string, samples []string) bool {
	if len(samples) == 0 {
		return true
	}
	password := config.DeriveEncryptionPassword(key)
	for _, s := range samples {
		if _, err := utils.DecryptString(s, password); err == nil {
			return true
		}
	}
	return false
}

func errKeyMismatch(source string) error {
	return fmt.Errorf("加密密钥（来源：%s）无法解密数据库中已有的凭证。密钥文件 %s 可能丢失或被替换：请从备份恢复密钥文件，或在配置中用 encryption-key 指定原密钥后再启动",
		source, config.GlobalCfg.EncryptionKeyFile)
}

func useEncryptionKey(key, source string) {
	config.GlobalCfg.EncryptionKey = key
	config.GlobalCfg.EncryptionPassword = config.DeriveEncryptionPassword(key)
	EncryptionKeySource = source
}

// WriteEncryptionKeyFile 以 0600 权限写入密钥文件（先写临时文件再改名，避免写一半）。
func WriteEncryptionKeyFile(key string) error {
	file := config.GlobalCfg.EncryptionKeyFile
	if file == "" {
		return errors.New("未配置 encryption-key-file")
	}
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		return err
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, []byte(key+"\n"), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

// ResolveEncryptionKey 在数据库初始化之后、任何凭证加解密之前调用：
//  1. 显式配置了 encryption-key：直接使用；
//  2. 存在密钥文件：使用文件中的密钥；
//  3. 全新安装（数据库中没有已加密数据）：生成 256 位随机密钥写入密钥文件；
//  4. 旧版本升级且一直使用默认口令：继续使用默认口令保证可用，并提示尽快轮换。
//
// 选定的密钥必须能解开数据库中已有的密文，否则拒绝启动。
func ResolveEncryptionKey() error {
	samples, err := encryptedSamples()
	if err != nil {
		return err
	}
	if config.GlobalCfg.EncryptionKey != "" {
		if !keyMatches(config.GlobalCfg.EncryptionKey, samples) {
			return errKeyMismatch("配置项 encryption-key")
		}
		useEncryptionKey(config.GlobalCfg.EncryptionKey, KeySourceConfig)
		return nil
	}
	if data, err := os.ReadFile(config.GlobalCfg.EncryptionKeyFile); err == nil {
		key := strings.TrimSpace(string(data))
		if key == "" {
			return fmt.Errorf("密钥文件 %s 为空", config.GlobalCfg.EncryptionKeyFile)
		}
		if !keyMatches(key, samples) {
			return errKeyMismatch("密钥文件")
		}
		useEncryptionKey(key, KeySourceFile)
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}

	if len(samples) > 0 {
		// 没有密钥文件但已有密文：只可能是一直使用默认口令的旧版本；默认口令也解不开说明密钥文件丢失
		if !keyMatches(config.LegacyDefaultEncryptionKey, samples) {
			return errKeyMismatch("历史默认口令，密钥文件不存在")
		}
		useEncryptionKey(config.LegacyDefaultEncryptionKey, KeySourceLegacyDefault)
		log.Warn("凭证仍在使用历史默认加密口令，存在泄露风险。请执行 `--new-encryption-key <新口令>` 轮换密钥，或设置 encryption-key。")
		fmt.Println("[安全警告] 凭证仍在使用历史默认加密口令，请尽快执行 --new-encryption-key 轮换密钥。")
		return nil
	}

	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	key := hex.EncodeToString(b)
	if err := WriteEncryptionKeyFile(key); err != nil {
		return fmt.Errorf("写入密钥文件失败: %w", err)
	}
	useEncryptionKey(key, KeySourceFile)
	log.Info("已生成新的凭证加密密钥", log.String("file", config.GlobalCfg.EncryptionKeyFile))
	return nil
}

// MigrateLegacySecrets 把旧版 AES-CBC 密文重新加密为 v2（AES-GCM），密钥不变，可重复执行。
func MigrateLegacySecrets() error {
	key := config.GlobalCfg.EncryptionPassword
	credentials, err := repository.CredentialRepository.FindAll(orgctx.Background())
	if err != nil {
		return err
	}
	for i := range credentials {
		c := credentials[i]
		if !c.Encrypted || !(utils.IsLegacySecret(c.Password) || utils.IsLegacySecret(c.PrivateKey) || utils.IsLegacySecret(c.Passphrase)) {
			continue
		}
		if err := CredentialService.Decrypt(&c, key); err != nil {
			return fmt.Errorf("迁移凭证 %s 失败: %w", c.Name, err)
		}
		if err := CredentialService.Encrypt(&c, key); err != nil {
			return err
		}
		if err := repository.CredentialRepository.UpdateById(orgctx.Background(), &c, c.ID); err != nil {
			return err
		}
	}
	assets, err := repository.AssetRepository.FindAll(orgctx.Background())
	if err != nil {
		return err
	}
	for i := range assets {
		a := assets[i]
		if !a.Encrypted || !(utils.IsLegacySecret(a.Password) || utils.IsLegacySecret(a.PrivateKey) || utils.IsLegacySecret(a.Passphrase)) {
			continue
		}
		if err := AssetService.Decrypt(&a, key); err != nil {
			return fmt.Errorf("迁移资产 %s 失败: %w", a.Name, err)
		}
		if err := AssetService.Encrypt(&a, key); err != nil {
			return err
		}
		if err := repository.AssetRepository.UpdateById(orgctx.Background(), &a, a.ID); err != nil {
			return err
		}
	}
	gateways, err := repository.GatewayRepository.FindAll(orgctx.Background())
	if err != nil {
		return err
	}
	for i := range gateways {
		g := gateways[i]
		if !GatewayService.HasPlaintext(&g) {
			continue
		}
		// 历史版本网关密钥为明文，加密后写回
		if err := GatewayService.Encrypt(&g, key); err != nil {
			return err
		}
		if err := repository.GatewayRepository.UpdateById(orgctx.Background(), &g, g.ID); err != nil {
			return err
		}
	}
	return EncryptPlaintextAttributes()
}

// EncryptPlaintextAttributes 历史版本中资产属性里的密钥（SOCKS 代理密码、Kubernetes 客户端私钥）为明文，加密后写回，可重复执行
func EncryptPlaintextAttributes() error {
	attrs, err := repository.AssetRepository.FindSecretAttributes(orgctx.Background())
	if err != nil {
		return err
	}
	for _, a := range attrs {
		if strings.HasPrefix(a.Value, "v2:") {
			continue
		}
		encrypted, err := repository.EncryptAttributeValue(a.Name, a.Value, config.GlobalCfg.EncryptionPassword)
		if err != nil {
			return err
		}
		if encrypted == a.Value {
			continue
		}
		if err := repository.AssetRepository.UpdateAttributeValue(orgctx.Background(), a.AssetId, a.Name, encrypted); err != nil {
			return err
		}
	}
	return nil
}
