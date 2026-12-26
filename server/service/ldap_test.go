// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"next-terminal/server/config"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/model"
	"next-terminal/server/repository"

	"github.com/go-ldap/ldap/v3"
)

// fakeLdap 记录收到的绑定与搜索，按预设返回结果
type fakeLdap struct {
	entries   []*ldap.Entry
	searchErr error
	passwords map[string]string // DN -> 密码，包括服务账号
	binds     []string
	filters   []string
}

func (f *fakeLdap) Bind(dn, password string) error {
	f.binds = append(f.binds, dn)
	if pw, ok := f.passwords[dn]; ok && password != "" && pw == password {
		return nil
	}
	return ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid credentials"))
}

func (f *fakeLdap) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	f.filters = append(f.filters, req.Filter)
	return &ldap.SearchResult{Entries: f.entries}, f.searchErr
}

func (f *fakeLdap) SearchWithPaging(req *ldap.SearchRequest, _ uint32) (*ldap.SearchResult, error) {
	return f.Search(req)
}

func (f *fakeLdap) Close() error { return nil }

const testBindDN = "cn=svc,dc=example,dc=org"

// useFakeLdap 开启 LDAP 登录并把连接换成假连接，测试结束后恢复
func useFakeLdap(t *testing.T, f *fakeLdap, jit bool) *int {
	t.Helper()
	dials := 0
	origDial := ldapDial
	ldapDial = func(LdapConfig) (ldapConn, error) { dials++; return f, nil }
	setProps(t, map[string]interface{}{
		PropLdapEnable:       "true",
		PropLdapURL:          "ldap://ldap.example.org:389",
		PropLdapBindDN:       testBindDN,
		PropLdapBindPassword: "svc-pass",
		PropLdapBaseDN:       "dc=example,dc=org",
		PropLdapUserFilter:   "(uid={username})",
		PropLdapJIT:          map[bool]string{true: "true", false: "false"}[jit],
	})
	if f.passwords == nil {
		f.passwords = map[string]string{}
	}
	f.passwords[testBindDN] = "svc-pass"
	t.Cleanup(func() { ldapDial = origDial })
	return &dials
}

// setProps 写入配置项，测试结束后清空（各测试共用一个数据库）
func setProps(t *testing.T, props map[string]interface{}) {
	t.Helper()
	// 新建用户时读取默认空间大小等配置
	if err := PropertyService.InitProperties(); err != nil {
		t.Fatal(err)
	}
	if err := PropertyService.Update(props); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		reset := map[string]interface{}{}
		for k := range props {
			reset[k] = ""
		}
		_ = PropertyService.Update(reset)
	})
}

func uniqueName(prefix string) string { return prefix + NewToken()[:8] }

func ldapUser(uid string) *ldap.Entry {
	return ldap.NewEntry("uid="+uid+",ou=people,dc=example,dc=org", map[string][]string{
		"uid": {uid}, "cn": {"Name " + uid}, "mail": {uid + "@example.org"}, "entryUUID": {"uuid-" + uid},
	})
}

func cleanupUser(t *testing.T, username string) {
	t.Cleanup(func() {
		if u, err := repository.UserRepository.FindByUsername(tctx, username); err == nil {
			_ = UserService.DeleteUserById(u.ID)
		}
	})
}

func TestLdapEmptyPasswordRejectedBeforeAnyBind(t *testing.T) {
	f := &fakeLdap{entries: []*ldap.Entry{ldapUser("alice")}}
	dials := useFakeLdap(t, f, true)
	if _, err := LdapService.Authenticate("alice", ""); err == nil {
		t.Fatal("empty password accepted")
	}
	if _, err := LdapService.Login("alice", ""); err == nil {
		t.Fatal("empty password login accepted")
	}
	if *dials != 0 || len(f.binds) != 0 {
		t.Fatalf("empty password reached the server: dials=%d binds=%v", *dials, f.binds)
	}
}

func TestLdapEmptyBindPasswordRejected(t *testing.T) {
	f := &fakeLdap{}
	useFakeLdap(t, f, true)
	cfg := LdapConfig{URL: "ldap://x", BindDN: testBindDN, BaseDN: "dc=x", UserFilter: "(uid={username})"}
	if _, err := cfg.connect(); err == nil || len(f.binds) != 0 {
		t.Fatalf("service bind with empty password: err=%v binds=%v", err, f.binds)
	}
}

func TestLdapUserFilterEscapesInput(t *testing.T) {
	cfg := LdapConfig{UserFilter: "(&(objectClass=person)(uid={username}))"}
	got := cfg.userFilter("a*)(uid=*")
	want := `(&(objectClass=person)(uid=a\2a\29\28uid=\2a))`
	if got != want {
		t.Fatalf("filter = %s, want %s", got, want)
	}
	if _, err := ldap.CompileFilter(got); err != nil {
		t.Fatalf("escaped filter does not compile: %v", err)
	}

	f := &fakeLdap{entries: []*ldap.Entry{ldapUser("alice")}}
	useFakeLdap(t, f, true)
	_, _ = LdapService.Authenticate("*", "x")
	if len(f.filters) != 1 || f.filters[0] != `(uid=\2a)` {
		t.Fatalf("search filter = %v", f.filters)
	}
}

func TestLdapRequiresExactlyOneResult(t *testing.T) {
	alice := ldapUser("alice")
	cases := []struct {
		name    string
		entries []*ldap.Entry
		err     error
	}{
		{"none", nil, nil},
		{"two", []*ldap.Entry{alice, ldapUser("alice2")}, nil},
		{"size limit", []*ldap.Entry{alice}, ldap.NewError(ldap.LDAPResultSizeLimitExceeded, errors.New("size limit"))},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeLdap{entries: c.entries, searchErr: c.err, passwords: map[string]string{alice.DN: "pw"}}
			useFakeLdap(t, f, true)
			if _, err := LdapService.Authenticate("alice", "pw"); err == nil {
				t.Fatal("accepted")
			}
			// 只做了服务账号绑定，没有以任何用户身份绑定
			if len(f.binds) != 1 || f.binds[0] != testBindDN {
				t.Fatalf("binds = %v", f.binds)
			}
		})
	}

	f := &fakeLdap{entries: []*ldap.Entry{alice}, passwords: map[string]string{alice.DN: "pw"}}
	useFakeLdap(t, f, true)
	if _, err := LdapService.Authenticate("alice", "wrong"); err == nil {
		t.Fatal("wrong password accepted")
	}
	e, err := LdapService.Authenticate("alice", "pw")
	if err != nil || e.Username != "alice" || e.Mail != "alice@example.org" || e.Nickname != "Name alice" {
		t.Fatalf("authenticate: %+v %v", e, err)
	}
	if last := f.binds[len(f.binds)-1]; last != alice.DN {
		t.Fatalf("user bind DN = %s", last)
	}
}

func TestLdapLoginJIT(t *testing.T) {
	name := uniqueName("ldapjit")
	cleanupUser(t, name)
	entry := ldapUser(name)
	f := &fakeLdap{entries: []*ldap.Entry{entry}, passwords: map[string]string{entry.DN: "pw"}}

	useFakeLdap(t, f, false)
	if _, err := LdapService.Login(name, "pw"); !errors.Is(err, ErrExternalNoAccount) {
		t.Fatalf("JIT off: %v", err)
	}
	if _, err := repository.UserRepository.FindByUsername(tctx, name); !isNotFound(err) {
		t.Fatal("JIT off created an account")
	}

	useFakeLdap(t, f, true)
	u, err := LdapService.Login(name, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if u.Source != nt.SourceLdap || u.Type != nt.TypeUser || u.Status != nt.StatusEnabled || u.Mail != name+"@example.org" {
		t.Fatalf("created user: %+v", u)
	}
	if roles, _ := RoleService.GetRolesByUserId(u.ID); len(roles) != 0 {
		t.Fatalf("JIT user has roles %v", roles)
	}
	// 随机的本地密码不能用于登录
	if VerifyPassword(&model.User{Password: u.Password}, "pw") == nil {
		t.Fatal("local password hash matches the directory password")
	}
	// 再次登录复用同一账号
	again, err := LdapService.Login(name, "pw")
	if err != nil || again.ID != u.ID {
		t.Fatalf("second login: %+v %v", again, err)
	}
}

func TestLdapRefusesLocalUserWithSameName(t *testing.T) {
	name := uniqueName("ldaplocal")
	cleanupUser(t, name)
	local := model.User{ID: NewToken()[:36], Username: name, Password: "x", Type: nt.TypeAdmin, Status: nt.StatusEnabled}
	if err := repository.UserRepository.Create(tctx, &local); err != nil {
		t.Fatal(err)
	}
	entry := ldapUser(name)
	f := &fakeLdap{entries: []*ldap.Entry{entry}, passwords: map[string]string{entry.DN: "pw"}}
	useFakeLdap(t, f, true)
	if _, err := LdapService.Login(name, "pw"); !errors.Is(err, ErrExternalConflict) {
		t.Fatalf("directory user took over a local account: %v", err)
	}
	// 本地账号的密码从不向目录验证
	if err := VerifyPassword(&local, "pw"); err == nil {
		t.Fatal("local user verified against LDAP")
	}
}

func TestLdapLoginRequiresEnabled(t *testing.T) {
	entry := ldapUser("alice")
	f := &fakeLdap{entries: []*ldap.Entry{entry}, passwords: map[string]string{entry.DN: "pw"}}
	dials := useFakeLdap(t, f, true)
	setProps(t, map[string]interface{}{PropLdapEnable: "false"})
	if _, err := LdapService.Login("alice", "pw"); err == nil || *dials != 0 {
		t.Fatalf("disabled login: %v dials=%d", err, *dials)
	}
}

func TestLdapConfigNormalize(t *testing.T) {
	c := LdapConfig{URL: "ldaps://dc.example.org", BaseDN: "dc=example,dc=org", UserFilter: "(&(objectClass=user)(sAMAccountName={username}))"}
	if err := c.normalize(); err != nil || c.AttrUsername != "sAMAccountName" || c.AttrNickname != "cn" || c.AttrMail != "mail" {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []LdapConfig{
		{URL: "http://x", BaseDN: "dc=x", UserFilter: "(uid={username})"},
		{URL: "ldap://x", BaseDN: "", UserFilter: "(uid={username})"},
		{URL: "ldap://x", BaseDN: "dc=x", UserFilter: "(uid=alice)"},
		{URL: "ldap://x", BaseDN: "dc=x", UserFilter: "(uid={username}"},
	} {
		if err := bad.normalize(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func ldapIdent(name string) ExternalIdentity {
	return ExternalIdentity{Source: nt.SourceLdap, Issuer: ldapIssuer, ID: "uuid-" + name, Username: name, Nickname: "old"}
}

func TestLdapSync(t *testing.T) {
	setProps(t, map[string]interface{}{})
	keep, same, gone, fresh, local := uniqueName("synckeep"), uniqueName("syncsame"), uniqueName("syncgone"), uniqueName("syncnew"), uniqueName("synclocal")
	for _, n := range []string{keep, same, gone, fresh, local} {
		cleanupUser(t, n)
	}
	for _, n := range []string{keep, same, gone} {
		id := ldapIdent(n)
		id.Mail = n + "@example.org"
		if _, err := createExternalUser(id); err != nil {
			t.Fatal(err)
		}
	}
	if err := repository.UserRepository.Create(tctx, &model.User{ID: NewToken()[:36], Username: local, Status: nt.StatusEnabled}); err != nil {
		t.Fatal(err)
	}

	if _, err := syncLdapEntries(nil); err == nil {
		t.Fatal("empty directory must not disable everyone")
	}

	// keep：目录里改了大小写、清空了邮箱；same：没有变化；local：本地同名账号
	r, err := syncLdapEntries([]LdapEntry{
		{ID: "uuid-" + keep, Username: strings.ToUpper(keep), Nickname: "Keep"},
		{ID: "uuid-" + same, Username: same, Nickname: "old", Mail: same + "@example.org"},
		{ID: "uuid-" + fresh, Username: fresh, Nickname: "Fresh"},
		{ID: "uuid-" + local, Username: local},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r.Created != 1 || r.Updated != 1 || r.Skipped != 1 || r.Disabled < 1 || r.Failed != 0 {
		t.Fatalf("result %+v", r)
	}
	get := func(n string) model.User {
		u, err := repository.UserRepository.FindByUsername(tctx, n)
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		return u
	}
	if u := get(keep); u.Nickname != "Keep" || u.Mail != "" || u.Status != nt.StatusEnabled {
		t.Errorf("updated (mail must be cleared): %+v", u)
	}
	if _, err := repository.UserRepository.FindByUsername(tctx, strings.ToUpper(keep)); !isNotFound(err) {
		t.Error("case change created a second account")
	}
	if u := get(same); u.Status != nt.StatusEnabled {
		t.Errorf("unchanged user: %+v", u)
	}
	if u := get(gone); u.Status != nt.StatusDisabled {
		t.Errorf("missing user not disabled: %+v", u)
	}
	if u := get(fresh); u.Source != nt.SourceLdap || u.Type != nt.TypeUser || u.ExternalID != "uuid-"+fresh {
		t.Errorf("created: %+v", u)
	}
	if u := get(local); u.Source != "" || u.Status != nt.StatusEnabled {
		t.Errorf("local user touched: %+v", u)
	}
}

// H1：账号按外部唯一标识绑定，不按用户名
func TestExternalIdentityBinding(t *testing.T) {
	setProps(t, map[string]interface{}{})
	name := uniqueName("bind")
	cleanupUser(t, name)
	u, err := ResolveExternalUser(ldapIdent(name), true)
	if err != nil || u.ExternalIssuer != ldapIssuer || u.ExternalID != "uuid-"+name {
		t.Fatalf("create: %+v %v", u, err)
	}
	// 目录里只改了大小写：同一个账号，本地用户名不变
	id := ldapIdent(name)
	id.Username = strings.ToUpper(name)
	if again, err := ResolveExternalUser(id, true); err != nil || again.ID != u.ID || again.Username != name || again.Renamed {
		t.Fatalf("case change: %+v %v", again, err)
	}
	// 同名但唯一标识不同（离职后重名的新员工）：拒绝
	other := ldapIdent(name)
	other.ID = "uuid-someone-else"
	if _, err := ResolveExternalUser(other, true); !errors.Is(err, ErrExternalIdentity) {
		t.Fatalf("same username, different id: %v", err)
	}
	// 同一用户名、同一来源但不同 issuer 的 OIDC 身份同样拒绝
	if _, err := ResolveExternalUser(ExternalIdentity{Source: nt.SourceLdap, Issuer: "other", ID: "uuid-" + name, Username: name}, true); !errors.Is(err, ErrExternalIdentity) {
		t.Fatalf("different issuer: %v", err)
	}
	// 缺少唯一标识：拒绝
	if _, err := ResolveExternalUser(ExternalIdentity{Source: nt.SourceLdap, Issuer: ldapIssuer, Username: name}, true); err == nil {
		t.Fatal("identity without id accepted")
	}
}

// H1：本分支早期创建、尚未记录外部身份的账号在首次登录时补写
func TestExternalIdentityBackfill(t *testing.T) {
	setProps(t, map[string]interface{}{})
	name := uniqueName("backfill")
	cleanupUser(t, name)
	legacy := model.User{ID: NewToken()[:36], Username: name, Password: "x", Source: nt.SourceOidc, Status: nt.StatusEnabled}
	if err := repository.UserRepository.Create(tctx, &legacy); err != nil {
		t.Fatal(err)
	}
	id := ExternalIdentity{Source: nt.SourceOidc, Issuer: "https://idp.example", ID: "sub-1", Username: name}
	u, err := ResolveExternalUser(id, false)
	if err != nil || u.ID != legacy.ID {
		t.Fatalf("backfill login: %+v %v", u, err)
	}
	stored, _ := repository.UserRepository.FindById(tctx, legacy.ID)
	if stored.ExternalIssuer != id.Issuer || stored.ExternalID != id.ID {
		t.Fatalf("not backfilled: %+v", stored)
	}
	id.ID = "sub-2"
	if _, err := ResolveExternalUser(id, false); !errors.Is(err, ErrExternalIdentity) {
		t.Fatalf("second identity took over a backfilled account: %v", err)
	}
}

// L2：用户名按 NFKC + 大小写比较，拒绝不可见字符
func TestExternalUsernameNormalization(t *testing.T) {
	setProps(t, map[string]interface{}{})
	name := uniqueName("norm")
	cleanupUser(t, name)
	local := model.User{ID: NewToken()[:36], Username: name, Password: "x", Type: nt.TypeAdmin, Status: nt.StatusEnabled}
	if err := repository.UserRepository.Create(tctx, &local); err != nil {
		t.Fatal(err)
	}
	fullwidth := strings.Map(func(r rune) rune {
		if r >= '!' && r <= '~' {
			return r + 0xFEE0
		}
		return r
	}, name)
	for _, variant := range []string{strings.ToUpper(name), fullwidth} {
		id := ExternalIdentity{Source: nt.SourceOidc, Issuer: "iss", ID: "sub-" + variant, Username: variant}
		if _, err := ResolveExternalUser(id, true); !errors.Is(err, ErrExternalConflict) {
			t.Errorf("%q took over local %q: %v", variant, name, err)
		}
	}
	for _, bad := range []string{"ad​min", "ad\u0007min", "‮admin", "  "} {
		if _, err := normalizeExternalUsername(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if got, err := normalizeExternalUsername("ａｌｉｃｅ"); err != nil || got != "alice" {
		t.Errorf("NFKC: %q %v", got, err)
	}
}

// L7：管理员接口创建的用户总是本地账号
func TestCreateUserForcesLocalSource(t *testing.T) {
	setProps(t, map[string]interface{}{})
	name := uniqueName("forcelocal")
	cleanupUser(t, name)
	id, err := UserService.CreateUser(tctx, model.User{Username: name, Password: "Passw0rd!x", Nickname: name, Type: nt.TypeUser,
		Source: nt.SourceOidc, ExternalIssuer: "iss", ExternalID: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	u, err := repository.UserRepository.FindById(tctx, id)
	if err != nil || u.Source != nt.SourceLocal || u.ExternalID != "" || u.ExternalIssuer != "" {
		t.Fatalf("%+v %v", u, err)
	}
}

// L8：同一个人并发首次登录只建一个账号，其余请求取到同一个账号
func TestExternalJITConcurrent(t *testing.T) {
	setProps(t, map[string]interface{}{})
	name := uniqueName("race")
	cleanupUser(t, name)
	const n = 4
	ids := make(chan string, n)
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			u, err := ResolveExternalUser(ldapIdent(name), true)
			if err != nil {
				errs <- err
				return
			}
			ids <- u.ID
		}()
	}
	wg.Wait()
	close(ids)
	close(errs)
	for err := range errs {
		t.Errorf("concurrent login failed: %v", err)
	}
	var first string
	for id := range ids {
		if first == "" {
			first = id
		} else if id != first {
			t.Fatalf("two accounts created: %s %s", first, id)
		}
	}
}

// L8：建号失败后（另一请求已建好）重新查询
func TestExternalJITRequeryAfterCreateFailure(t *testing.T) {
	setProps(t, map[string]interface{}{})
	name := uniqueName("requery")
	cleanupUser(t, name)
	existing, err := createExternalUser(ldapIdent(name))
	if err != nil {
		t.Fatal(err)
	}
	// 模拟第一次查询时账号还不存在：直接走建号，建号因重名失败后应重新查到已有账号
	if _, err := createExternalUser(ldapIdent(name)); err == nil {
		t.Fatal("duplicate create succeeded")
	}
	u, err := ResolveExternalUser(ldapIdent(name), true)
	if err != nil || u.ID != existing.ID {
		t.Fatalf("%+v %v", u, err)
	}
}

// LDAP 条目的唯一标识：objectGUID（二进制）编码为十六进制，entryUUID 原样；可指定属性名
func TestLdapEntryID(t *testing.T) {
	guid := []byte{0x01, 0xff, 0x00, 0x7f, 0x80, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0}
	ad := &ldap.Entry{DN: "cn=a", Attributes: []*ldap.EntryAttribute{{Name: "objectGUID", ByteValues: [][]byte{guid}, Values: []string{string(guid)}}}}
	if got := (LdapConfig{}).entryID(ad); got != "01ff007f80102030405060708090a0b0" {
		t.Fatalf("objectGUID = %s", got)
	}
	ol := ldap.NewEntry("uid=a", map[string][]string{"entryUUID": {"5b1c-uuid"}, "employeeNumber": {"E100"}})
	if got := (LdapConfig{}).entryID(ol); got != "5b1c-uuid" {
		t.Fatalf("entryUUID = %s", got)
	}
	if got := (LdapConfig{AttrUID: "employeeNumber"}).entryID(ol); got != "E100" {
		t.Fatalf("custom attr = %s", got)
	}
}

// 绑定密码加密入库，轮换加密口令时一并重新加密
func TestLdapBindPasswordEncryptedAtRest(t *testing.T) {
	oldKey, newKey := "old-key-for-test", "rotated-key-for-test"
	orig := config.GlobalCfg.EncryptionPassword
	t.Cleanup(func() { config.GlobalCfg.EncryptionPassword = orig })
	config.GlobalCfg.EncryptionPassword = config.DeriveEncryptionPassword(oldKey)
	setProps(t, map[string]interface{}{PropLdapBindPassword: "svc-pass"})
	p, err := repository.PropertyRepository.FindByName(tctx, PropLdapBindPassword)
	if err != nil || !strings.HasPrefix(p.Value, "v2:") || strings.Contains(p.Value, "svc-pass") {
		t.Fatalf("stored %q %v", p.Value, err)
	}
	if v, err := PropertyService.Secret(PropLdapBindPassword); err != nil || v != "svc-pass" {
		t.Fatalf("secret %q %v", v, err)
	}

	if err := NewCli().ChangeEncryptionKey(oldKey, newKey); err != nil {
		t.Fatal(err)
	}
	config.GlobalCfg.EncryptionPassword = config.DeriveEncryptionPassword(newKey)
	if v, err := PropertyService.Secret(PropLdapBindPassword); err != nil || v != "svc-pass" {
		t.Fatalf("after rotation %q %v", v, err)
	}
}

// ldapEntryAs 同一个目录用户（entryUUID 不变）换一个登录名
func ldapEntryAs(uuid, uid string) *ldap.Entry {
	return ldap.NewEntry("uid="+uid+",ou=people,dc=example,dc=org", map[string][]string{
		"uid": {uid}, "cn": {"Name " + uid}, "mail": {uid + "@example.org"}, "entryUUID": {uuid},
	})
}

// 目录里改了登录名：LDAP 登录时本地用户名跟着改，ID、授权不变；未退出的登录记录改用新名字，已结束的保留原名
func TestLdapLoginFollowsRename(t *testing.T) {
	oldName, newName := uniqueName("rnold"), uniqueName("rnnew")
	cleanupUser(t, oldName)
	cleanupUser(t, newName)
	uuid := "uuid-" + oldName
	before := ldapEntryAs(uuid, oldName)
	f := &fakeLdap{entries: []*ldap.Entry{before}, passwords: map[string]string{before.DN: "pw"}}
	useFakeLdap(t, f, true)
	u, err := LdapService.Login(oldName, "pw")
	if err != nil {
		t.Fatal(err)
	}
	alive := model.LoginLog{ID: NewToken(), Username: oldName, State: "1"}
	ended := model.LoginLog{ID: NewToken(), Username: oldName, State: "1", LogoutTime: common.NowJsonTime()}
	for _, l := range []*model.LoginLog{&alive, &ended} {
		if err := repository.LoginLogRepository.Create(tctx, l); err != nil {
			t.Fatal(err)
		}
	}

	after := ldapEntryAs(uuid, newName)
	f.entries, f.passwords[after.DN] = []*ldap.Entry{after}, "pw"
	got, err := LdapService.Login(newName, "pw")
	if err != nil || got.ID != u.ID || got.Username != newName || !got.Renamed || !strings.Contains(got.Note, newName) {
		t.Fatalf("rename: %+v %v", got, err)
	}
	if stored, _ := repository.UserRepository.FindById(tctx, u.ID); stored.Username != newName {
		t.Fatalf("stored username %q", stored.Username)
	}
	if l, _ := repository.LoginLogRepository.FindById(tctx, alive.ID); l.Username != newName {
		t.Errorf("alive login log keeps old name %q", l.Username)
	}
	if l, _ := repository.LoginLogRepository.FindById(tctx, ended.ID); l.Username != oldName {
		t.Errorf("finished login log rewritten to %q", l.Username)
	}
	// 再次登录不再改名
	if again, err := LdapService.Login(newName, "pw"); err != nil || again.Renamed || again.Note != "" {
		t.Fatalf("second login: %+v %v", again, err)
	}
}

// 新名字与已有账号（含本地账号，NFKC + 大小写）重名：不改名，按外部身份放行并给出原因；新名字含不可见字符：拒绝
func TestExternalRenameConflict(t *testing.T) {
	setProps(t, map[string]interface{}{})
	name, taken := uniqueName("rnc"), uniqueName("rntaken")
	cleanupUser(t, name)
	cleanupUser(t, taken)
	u, err := ResolveExternalUser(ldapIdent(name), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.UserRepository.Create(tctx, &model.User{ID: NewToken()[:36], Username: taken, Password: "x", Type: nt.TypeAdmin, Status: nt.StatusEnabled}); err != nil {
		t.Fatal(err)
	}
	id := ldapIdent(name)
	id.Username = strings.ToUpper(taken)
	got, err := ResolveExternalUser(id, true)
	if err != nil || got.ID != u.ID || got.Username != name || got.Renamed || !strings.Contains(got.Note, "重名") {
		t.Fatalf("conflicting rename: %+v %v", got, err)
	}
	if stored, _ := repository.UserRepository.FindById(tctx, u.ID); stored.Username != name {
		t.Fatalf("renamed onto an existing account: %q", stored.Username)
	}
	id.Username = name + "​2"
	if _, err := ResolveExternalUser(id, true); err == nil {
		t.Fatal("rename to a name with an invisible character accepted")
	}
}

// 同步时目录改名：本地用户名跟着改并计入 Renamed；与已有账号重名时不改名，原因写进 Notes
func TestLdapSyncFollowsRename(t *testing.T) {
	setProps(t, map[string]interface{}{})
	a, aNew, b, taken := uniqueName("srna"), uniqueName("srnanew"), uniqueName("srnb"), uniqueName("srntaken")
	for _, n := range []string{a, aNew, b, taken} {
		cleanupUser(t, n)
	}
	ua, err := createExternalUser(ldapIdent(a))
	if err != nil {
		t.Fatal(err)
	}
	ub, err := createExternalUser(ldapIdent(b))
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.UserRepository.Create(tctx, &model.User{ID: NewToken()[:36], Username: taken, Status: nt.StatusEnabled}); err != nil {
		t.Fatal(err)
	}
	r, err := syncLdapEntries([]LdapEntry{
		{ID: "uuid-" + a, Username: aNew, Nickname: "old"},
		{ID: "uuid-" + b, Username: taken, Nickname: "old"},
		{ID: "uuid-" + taken, Username: taken},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r.Renamed != 1 || r.Failed != 0 || r.Disabled != 0 || len(r.Notes) != 2 {
		t.Fatalf("result %+v", r)
	}
	if u, _ := repository.UserRepository.FindById(tctx, ua.ID); u.Username != aNew || u.Status != nt.StatusEnabled {
		t.Errorf("renamed: %+v", u)
	}
	if u, _ := repository.UserRepository.FindById(tctx, ub.ID); u.Username != b || u.Status != nt.StatusEnabled {
		t.Errorf("conflicting rename: %+v", u)
	}
}

// 按外部唯一标识搜索的过滤器：objectGUID 还原为 \xx 转义的二进制，其他值用 EscapeFilter 转义，并保留用户过滤器的其他条件
func TestLdapIDFilter(t *testing.T) {
	ad := LdapConfig{UserFilter: "(&(objectClass=user)(sAMAccountName={username}))"}
	got, err := ad.idFilter("01ff007f80102030405060708090a0b0")
	want := `(&(&(objectClass=user)(sAMAccountName=*))(|(objectGUID=\01\ff\00\7f\80\10\20\30\40\50\60\70\80\90\a0\b0)(entryUUID=01ff007f80102030405060708090a0b0)))`
	if err != nil || got != want {
		t.Fatalf("default attrs:\n got %s\nwant %s (%v)", got, want, err)
	}
	ad.AttrUID = "objectGUID"
	got, _ = ad.idFilter("01ff007f80102030405060708090a0b0")
	if got != `(&(&(objectClass=user)(sAMAccountName=*))(objectGUID=\01\ff\00\7f\80\10\20\30\40\50\60\70\80\90\a0\b0))` {
		t.Fatalf("objectGUID: %s", got)
	}
	// entryUUID 不是十六进制：只按原文搜索 objectGUID 跳过
	ol := LdapConfig{UserFilter: "(uid={username})"}
	if got, _ := ol.idFilter("5b1c-uuid"); got != `(&(uid=*)(entryUUID=5b1c-uuid))` {
		t.Fatalf("entryUUID: %s", got)
	}
	// 自定义属性的值里有过滤器特殊字符：转义
	ol.AttrUID = "employeeNumber"
	if got, _ := ol.idFilter("a*)(uid=*"); got != `(&(uid=*)(employeeNumber=a\2a\29\28uid=\2a))` {
		t.Fatalf("custom attr: %s", got)
	}
	// 自定义属性里的二进制值存为十六进制：原文与还原的二进制两种都搜
	if got, _ := ol.idFilter("ff00"); got != `(&(uid=*)(|(employeeNumber=\ff\00)(employeeNumber=ff00)))` {
		t.Fatalf("custom binary attr: %s", got)
	}
	ad.AttrUID = "objectGUID"
	if _, err := ad.idFilter("not-hex"); err == nil {
		t.Fatal("objectGUID that is not hex accepted")
	}
	for _, c := range []LdapConfig{ad, ol} {
		f, err := c.idFilter("01ff007f80102030405060708090a0b0")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ldap.CompileFilter(f); err != nil {
			t.Fatalf("%s does not compile: %v", f, err)
		}
	}
}

// 已绑定外部身份的 LDAP 账号再次验证密码（API 令牌、内置 SSH）：按唯一标识找目录条目，与本地用户名无关
func TestLdapVerifyPasswordByExternalID(t *testing.T) {
	local, dirName := uniqueName("vpold"), uniqueName("vpnew")
	entry := ldapEntryAs("uuid-"+local, dirName)
	f := &fakeLdap{entries: []*ldap.Entry{entry}, passwords: map[string]string{entry.DN: "pw"}}
	useFakeLdap(t, f, true)
	// 本地仍叫旧名字（例如目录改名时与已有账号重名，没有跟随改名）
	u := &model.User{Username: local, Source: nt.SourceLdap, ExternalIssuer: ldapIssuer, ExternalID: "uuid-" + local}
	if err := VerifyPassword(u, "pw"); err != nil {
		t.Fatalf("verify by external id: %v", err)
	}
	if last := f.filters[len(f.filters)-1]; last != "(&(uid=*)(entryUUID=uuid-"+local+"))" {
		t.Fatalf("search filter %s", last)
	}
	if f.binds[len(f.binds)-1] != entry.DN {
		t.Fatalf("bound as %v", f.binds)
	}
	if err := VerifyPassword(u, "wrong"); err == nil {
		t.Fatal("wrong password accepted")
	}
	// 目录返回的条目不是绑定的那个身份：拒绝，且不以它绑定
	f.entries = []*ldap.Entry{ldapEntryAs("uuid-someone-else", dirName)}
	before := len(f.binds)
	if err := VerifyPassword(u, "pw"); !errors.Is(err, ErrExternalIdentity) {
		t.Fatalf("other entry: %v", err)
	}
	if len(f.binds) != before+1 { // 只有服务账号绑定
		t.Fatalf("bound as the wrong entry: %v", f.binds[before:])
	}
	// 其他 issuer 的身份：拒绝
	if err := VerifyPassword(&model.User{Username: local, Source: nt.SourceLdap, ExternalIssuer: "x", ExternalID: "uuid-" + local}, "pw"); !errors.Is(err, ErrExternalIdentity) {
		t.Fatalf("foreign issuer: %v", err)
	}
	// 尚未记录外部身份的旧账号：退回按用户名搜索
	f.entries = []*ldap.Entry{entry}
	if err := VerifyPassword(&model.User{Username: dirName, Source: nt.SourceLdap}, "pw"); err != nil {
		t.Fatalf("legacy account: %v", err)
	}
	if last := f.filters[len(f.filters)-1]; last != "(uid="+dirName+")" {
		t.Fatalf("legacy filter %s", last)
	}
}
