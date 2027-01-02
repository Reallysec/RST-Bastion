// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"testing"

	"next-terminal/server/common"
	"next-terminal/server/common/maps"
	"next-terminal/server/common/term"
	"next-terminal/server/config"
	"next-terminal/server/env"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

// 换了地址而没有重新填写密钥时，已保存的密钥不能留下来发往新地址。
// 账号类型写成别的值、不填，或分几步修改，都不能绕过

func rememberHostKey(t *testing.T, id string) {
	t.Helper()
	if err := env.GetDB().WithContext(tctx).Create(&model.KnownHost{ID: id, KeyType: "ssh-ed25519", PublicKey: "AAAA", Created: common.NowJsonTime()}).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = KnownHostService.Reset(tctx, id) })
}

func TestGatewayMoveDropsSecrets(t *testing.T) {
	type step struct{ kind, accountType, ip string }
	const old, moved = "10.8.1.1", "203.0.113.5"
	for name, c := range map[string]struct {
		saved string
		steps []step
	}{
		"未知类型":         {"password", []step{{"ssh", "x", moved}}},
		"不填类型":         {"password", []step{{"ssh", "", moved}}},
		"私钥未知类型":       {"private-key", []step{{"ssh", "x", moved}}},
		"先改私钥方式并换地址":   {"password", []step{{"ssh", "private-key", moved}, {"ssh", "password", moved}}},
		"先改密码方式并换地址":   {"private-key", []step{{"ssh", "password", moved}, {"ssh", "private-key", moved}}},
		"先改类型再换地址":     {"password", []step{{"ssh", "private-key", old}, {"ssh", "private-key", moved}, {"ssh", "password", moved}}},
		"先写未知类型再换地址":   {"password", []step{{"ssh", "x", old}, {"ssh", "private-key", moved}, {"ssh", "password", moved}}},
		"改成 RD 网关再换地址": {"private-key", []step{{"rdp", "password", old}, {"rdp", "password", moved}, {"ssh", "private-key", moved}}},
		"RD 网关用私钥方式":   {"password", []step{{"rdp", "private-key", moved}, {"rdp", "password", moved}}},
	} {
		t.Run(name, func(t *testing.T) {
			g := &model.AccessGateway{ID: utils.UUID(), Name: "mv", GatewayType: "ssh", IP: old, Port: 22, AccountType: c.saved, Username: "root", Created: common.NowJsonTime()}
			if c.saved == "password" {
				g.Password = "old-secret"
			} else {
				g.PrivateKey, g.Passphrase = "old-secret", "old-secret"
			}
			if err := GatewayService.Create(tctx, g); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = repository.GatewayRepository.DeleteById(tctx, g.ID) })
			hostKey := term.GatewayHostKeyID(g.ID)
			rememberHostKey(t, hostKey)
			for _, s := range c.steps {
				_, knownBefore := KnownHostService.Get(hostKey)
				err := GatewayService.UpdateById(tctx, &model.AccessGateway{Name: "mv", GatewayType: s.kind, IP: s.ip, Port: 22, AccountType: s.accountType, Username: "root"}, g.ID)
				m, findErr := GatewayService.findDecrypted(g.ID)
				if findErr != nil {
					t.Fatal(findErr)
				}
				if m.IP == moved && (m.Password == "old-secret" || m.PrivateKey == "old-secret" || m.Passphrase == "old-secret") {
					t.Fatalf("%+v 之后旧密钥会发往新地址", s)
				}
				if _, known := KnownHostService.Get(hostKey); err != nil && known != knownBefore {
					t.Errorf("%+v 被拒绝时不应清除主机密钥", s)
				}
			}
		})
	}
}

func TestGatewayAccountTypes(t *testing.T) {
	create := func(accountType string) (*model.AccessGateway, error) {
		g := &model.AccessGateway{ID: utils.UUID(), Name: "at", GatewayType: "ssh", IP: "10.8.1.2", Port: 22, AccountType: accountType, Username: "root", Password: "pw", Created: common.NowJsonTime()}
		t.Cleanup(func() { _ = repository.GatewayRepository.DeleteById(tctx, g.ID) })
		return g, GatewayService.Create(tctx, g)
	}
	if _, err := create("x"); err == nil {
		t.Error("新建时应拒绝未知的账号类型")
	}
	g, err := create("password")
	if err != nil {
		t.Fatal(err)
	}
	update := func(accountType, ip, password, key string) *model.AccessGateway {
		t.Helper()
		if err := GatewayService.UpdateById(tctx, &model.AccessGateway{Name: "at", GatewayType: "ssh", IP: ip, Port: 22, AccountType: accountType, Username: "root", Password: password, PrivateKey: key}, g.ID); err != nil {
			t.Fatal(err)
		}
		m, err := GatewayService.findDecrypted(g.ID)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := update("password", "10.8.1.2", "", ""); m.Password != "pw" {
		t.Errorf("地址没有变化时留空应保持原密码：%q", m.Password)
	}
	if m := update("", "10.8.1.2", "", ""); m.Password != "pw" || m.AccountType != "password" {
		t.Errorf("没有提交账号类型时应保持原来的：%q %q", m.AccountType, m.Password)
	}
	if m := update("private-key", "10.8.1.3", "", "new-key"); hasSecret(m.Password) || m.PrivateKey != "new-key" {
		t.Errorf("换成私钥后不应留下密码：%q %q", m.Password, m.PrivateKey)
	}
	if m := update("password", "10.8.1.3", "new-pw", ""); hasSecret(m.PrivateKey) || m.Password != "new-pw" {
		t.Errorf("换成密码后不应留下私钥：%q %q", m.PrivateKey, m.Password)
	}
}

func TestAssetMoveDropsSecrets(t *testing.T) {
	type step struct{ accountType, ip string }
	const old, moved = "10.9.1.1", "203.0.113.6"
	for name, c := range map[string]struct {
		saved string
		steps []step
	}{
		"未知类型":       {"custom", []step{{"x", moved}}},
		"不填类型":       {"custom", []step{{"", moved}}},
		"私钥未知类型":     {"private-key", []step{{"x", moved}}},
		"先改私钥方式并换地址": {"custom", []step{{"private-key", moved}, {"custom", moved}}},
		"先写未知类型再换地址": {"custom", []step{{"x", old}, {"x", moved}, {"custom", moved}}},
	} {
		t.Run(name, func(t *testing.T) {
			item := maps.Map{"name": "mv", "protocol": "ssh", "ip": old, "port": 22, "accountType": c.saved, "username": "root"}
			if c.saved == "custom" {
				item["password"] = "old-secret"
			} else {
				item["privateKey"], item["passphrase"] = "old-secret", "old-secret"
			}
			a, err := AssetService.Create(tctx, item)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = AssetService.DeleteById(tctx, a.ID) })
			hostKey := term.AssetHostKeyID(a.ID)
			rememberHostKey(t, hostKey)
			for _, s := range c.steps {
				_, knownBefore := KnownHostService.Get(hostKey)
				err := AssetService.UpdateById(tctx, a.ID, maps.Map{"name": "mv", "protocol": "ssh", "ip": s.ip, "port": 22, "accountType": s.accountType, "username": "root"})
				m, findErr := AssetService.FindByIdAndDecrypt(tctx, a.ID)
				if findErr != nil {
					t.Fatal(findErr)
				}
				if m.IP == moved && (m.Password == "old-secret" || m.PrivateKey == "old-secret" || m.Passphrase == "old-secret") {
					t.Fatalf("%+v 之后旧密钥会发往新地址", s)
				}
				if _, known := KnownHostService.Get(hostKey); err != nil && known != knownBefore {
					t.Errorf("%+v 被拒绝时不应清除主机密钥", s)
				}
			}
		})
	}
}

// 引用凭证的资产：不能靠不填或写错账号类型，绕过「只有凭证的创建者能改地址、换凭证」的检查
func TestAssetBindingAccountType(t *testing.T) {
	newCredential := func() string {
		c := &model.Credential{ID: utils.UUID(), Name: "mv", Type: "custom", Username: "root", Password: "pw", PrivateKey: "-", Passphrase: "-", Owner: utils.UUID(), Created: common.NowJsonTime()}
		if err := CredentialService.Create(tctx, c); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = repository.CredentialRepository.DeleteById(tctx, c.ID) })
		return c.ID
	}
	mine, others := newCredential(), newCredential()
	a, err := AssetService.Create(tctx, maps.Map{"name": "mv", "protocol": "ssh", "ip": "10.9.1.2", "port": 22, "accountType": "credential", "credentialId": mine})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = AssetService.DeleteById(tctx, a.ID) })
	existing, err := AssetService.FindByIdAndDecrypt(tctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	check := func(accountType, credentialId, ip string) error {
		return AssetService.CheckBindings(tctx, "someone", maps.Map{"protocol": "ssh", "ip": ip, "port": 22, "accountType": accountType, "credentialId": credentialId}, &existing)
	}
	for _, accountType := range []string{"", "x", "credential"} {
		if check(accountType, mine, "203.0.113.7") == nil {
			t.Errorf("账号类型 %q：修改地址等于把凭证发往新地址", accountType)
		}
		if check(accountType, others, "10.9.1.2") == nil {
			t.Errorf("账号类型 %q：不能换成别人的凭证", accountType)
		}
	}
	for _, credentialId := range []string{mine, ""} {
		if err := check("", credentialId, "10.9.1.2"); err != nil {
			t.Errorf("地址和凭证都没有变化时可以保存：%v", err)
		}
	}
}

func TestAssetPrivateKeyAfterSwitch(t *testing.T) {
	a, err := AssetService.Create(tctx, maps.Map{"name": "mv", "protocol": "ssh", "ip": "10.9.1.3", "port": 22, "accountType": "custom", "username": "root", "password": "pw"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = AssetService.DeleteById(tctx, a.ID) })
	// 早期数据：密码方式的资产上还留着不用的私钥
	stale, err := utils.EncryptString("old-secret", config.GlobalCfg.EncryptionPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.AssetRepository.UpdateById(tctx, &model.Asset{PrivateKey: stale}, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := AssetService.UpdateById(tctx, a.ID, maps.Map{"name": "mv", "protocol": "ssh", "ip": "203.0.113.8", "port": 22, "accountType": "private-key", "username": "root"}); err != nil {
		t.Fatal(err)
	}
	if m, err := AssetService.FindByIdAndDecrypt(tctx, a.ID); err != nil || hasSecret(m.PrivateKey) {
		t.Errorf("不应沿用旧私钥：%q %v", m.PrivateKey, err)
	}
}

// 资产上的其他账号与授权凭证：换类型时不能留下原来的密钥，也不接受未知的类型
func TestAssetAccountSwitchDropsSecrets(t *testing.T) {
	asset := testAsset(t, "acc")
	a := &model.AssetAccount{AccountType: "custom", Username: "u", Password: "old-secret"}
	if err := AssetAccountService.Create(tctx, SuperAdminID, asset.ID, a); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "x"} {
		if AssetAccountService.Update(tctx, SuperAdminID, asset.ID, a.ID, &model.AssetAccount{AccountType: bad, Username: "u"}) == nil {
			t.Errorf("应拒绝账号类型 %q", bad)
		}
	}
	for _, kind := range []string{"private-key", "custom"} {
		if err := AssetAccountService.Update(tctx, SuperAdminID, asset.ID, a.ID, &model.AssetAccount{AccountType: kind, Username: "u"}); err != nil {
			t.Fatal(err)
		}
		if m, _ := repository.AssetAccountRepository.FindById(tctx, a.ID); hasSecret(m.Password) || hasSecret(m.PrivateKey) {
			t.Errorf("改成 %s 后不应留下原来的密钥", kind)
		}
	}
}

// 早期的网关没有使用的密钥是空值，保存时写成「-」：不算连接参数变化，不能断开在线会话
func TestGatewayRenameKeepsConnection(t *testing.T) {
	g := &model.AccessGateway{ID: utils.UUID(), Name: "old", GatewayType: "ssh", IP: "10.8.1.4", Port: 22, AccountType: "password", Username: "root", Password: "pw", Created: common.NowJsonTime()}
	if err := repository.GatewayRepository.Create(tctx, g); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.GatewayRepository.DeleteById(tctx, g.ID) })
	before, err := GatewayService.GetGatewayById(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := GatewayService.UpdateById(tctx, &model.AccessGateway{Name: "new", GatewayType: "ssh", IP: g.IP, Port: 22, AccountType: "password", Username: "root"}, g.ID); err != nil {
		t.Fatal(err)
	}
	if after, _ := GatewayService.GetGatewayById(g.ID); after != before {
		t.Error("只改名称不应重建网关")
	}
}
