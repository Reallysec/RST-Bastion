// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"next-terminal/server/common/nt"
	"next-terminal/server/log"
	"next-terminal/server/repository"

	"github.com/go-ldap/ldap/v3"
)

// LDAP 配置项（系统设置）
const (
	PropLdapEnable       = "enable-ldap"
	PropLdapURL          = "ldap-url"
	PropLdapStartTLS     = "ldap-start-tls"
	PropLdapSkipVerify   = "ldap-skip-verify"
	PropLdapBindDN       = "ldap-bind-dn"
	PropLdapBindPassword = "ldap-bind-password"
	PropLdapBaseDN       = "ldap-base-dn"
	PropLdapUserFilter   = "ldap-user-filter"
	PropLdapAttrUsername = "ldap-attr-username"
	PropLdapAttrNickname = "ldap-attr-nickname"
	PropLdapAttrMail     = "ldap-attr-mail"
	// 唯一标识属性，留空时 AD 用 objectGUID、OpenLDAP 用 entryUUID
	PropLdapAttrUID = "ldap-attr-uid"
	PropLdapJIT     = "ldap-jit"
	// 定时同步间隔（小时），0 表示不定时同步
	PropLdapSyncInterval = "ldap-sync-interval"
)

const (
	ldapTimeout = 10 * time.Second
	// 同步时每页条数，AD 默认单页上限 1000
	ldapPageSize = 500
	// 用户过滤器里代表登录名的占位符
	ldapUsernamePlaceholder = "{username}"
	// LDAP 账号外部身份的 issuer：只支持一个目录，固定值
	ldapIssuer = "ldap"
)

// ErrExternalAuth 外部认证失败。返回给用户的提示与本地密码错误相同，具体原因只写登录日志
var ErrExternalAuth = errors.New("账号或密码不正确")

// LdapConfig LDAP 连接与用户映射配置
type LdapConfig struct {
	URL          string `json:"url"`
	StartTLS     bool   `json:"startTls"`
	SkipVerify   bool   `json:"skipVerify"`
	BindDN       string `json:"bindDn"`
	BindPassword string `json:"bindPassword"`
	BaseDN       string `json:"baseDn"`
	UserFilter   string `json:"userFilter"`
	AttrUsername string `json:"attrUsername"`
	AttrNickname string `json:"attrNickname"`
	AttrMail     string `json:"attrMail"`
	AttrUID      string `json:"attrUid"`
}

// LdapEntry 目录中找到的用户
type LdapEntry struct {
	DN       string `json:"dn"`
	ID       string `json:"id"` // 唯一标识（objectGUID 为十六进制）
	Username string `json:"username"`
	Nickname string `json:"nickname"`
	Mail     string `json:"mail"`
}

// ldapConn go-ldap 连接中用到的部分，测试中替换为假连接
type ldapConn interface {
	Bind(username, password string) error
	Search(req *ldap.SearchRequest) (*ldap.SearchResult, error)
	SearchWithPaging(req *ldap.SearchRequest, pagingSize uint32) (*ldap.SearchResult, error)
	Close() error
}

var ldapDial = dialLdap

var LdapService = &ldapService{}

type ldapService struct {
	syncMu sync.Mutex
	// 上次同步时间（unix 秒），定时同步据此判断是否到期
	lastSync atomic.Int64
}

// Enabled 已开启 LDAP 登录（不含授权检查）
func (s *ldapService) Enabled() bool {
	return PropertyService.Bool(PropLdapEnable)
}

// JIT 目录用户首次登录时是否自动创建账号
func (s *ldapService) JIT() bool {
	return PropertyService.String(PropLdapJIT, "true") == "true"
}

// LoadConfig 读取已保存的配置（含解密后的绑定密码）
func (s *ldapService) LoadConfig() (LdapConfig, error) {
	pw, err := PropertyService.Secret(PropLdapBindPassword)
	if err != nil {
		return LdapConfig{}, err
	}
	return LdapConfig{
		URL:          PropertyService.String(PropLdapURL, ""),
		StartTLS:     PropertyService.Bool(PropLdapStartTLS),
		SkipVerify:   PropertyService.Bool(PropLdapSkipVerify),
		BindDN:       PropertyService.String(PropLdapBindDN, ""),
		BindPassword: pw,
		BaseDN:       PropertyService.String(PropLdapBaseDN, ""),
		UserFilter:   PropertyService.String(PropLdapUserFilter, ""),
		AttrUsername: PropertyService.String(PropLdapAttrUsername, ""),
		AttrNickname: PropertyService.String(PropLdapAttrNickname, ""),
		AttrMail:     PropertyService.String(PropLdapAttrMail, ""),
		AttrUID:      PropertyService.String(PropLdapAttrUID, ""),
	}, nil
}

var filterAttrPattern = regexp.MustCompile(`\(\s*([A-Za-z][A-Za-z0-9-]*)\s*=\s*\{username\}\s*\)`)

// normalize 补默认值并检查必填项
func (c *LdapConfig) normalize() error {
	c.URL = strings.TrimSpace(c.URL)
	c.BaseDN = strings.TrimSpace(c.BaseDN)
	c.UserFilter = strings.TrimSpace(c.UserFilter)
	u, err := url.Parse(c.URL)
	if c.URL == "" || err != nil || u.Host == "" || (u.Scheme != "ldap" && u.Scheme != "ldaps") {
		return errors.New("LDAP 地址格式应为 ldap://主机:端口 或 ldaps://主机:端口")
	}
	if c.BaseDN == "" {
		return errors.New("请填写 LDAP 搜索起点（Base DN）")
	}
	if !strings.Contains(c.UserFilter, ldapUsernamePlaceholder) {
		return errors.New("LDAP 用户过滤器必须包含 {username}")
	}
	if _, err := ldap.CompileFilter(strings.ReplaceAll(c.UserFilter, ldapUsernamePlaceholder, "x")); err != nil {
		return fmt.Errorf("LDAP 用户过滤器格式不正确：%v", err)
	}
	if c.AttrUsername == "" {
		// 没填登录名属性时取过滤器里与 {username} 比较的属性，如 (sAMAccountName={username})
		if m := filterAttrPattern.FindStringSubmatch(c.UserFilter); m != nil {
			c.AttrUsername = m[1]
		} else {
			c.AttrUsername = "uid"
		}
	}
	if c.AttrNickname == "" {
		c.AttrNickname = "cn"
	}
	if c.AttrMail == "" {
		c.AttrMail = "mail"
	}
	return nil
}

// userFilter 用登录名替换占位符；登录名按 RFC 4515 转义，防止注入 *、(、) 等改变过滤条件
func (c LdapConfig) userFilter(username string) string {
	return strings.ReplaceAll(c.UserFilter, ldapUsernamePlaceholder, ldap.EscapeFilter(username))
}

// allUsersFilter 同步时列出全部用户：占位符换成通配符
func (c LdapConfig) allUsersFilter() string {
	return strings.ReplaceAll(c.UserFilter, ldapUsernamePlaceholder, "*")
}

func (c LdapConfig) attributes() []string {
	attrs := []string{c.AttrUsername, c.AttrNickname, c.AttrMail}
	if c.AttrUID != "" {
		return append(attrs, c.AttrUID)
	}
	return append(attrs, "objectGUID", "entryUUID")
}

// entryID 唯一标识：二进制值（objectGUID）编码为十六进制，保证同一个 GUID 每次得到同样的字符串
func (c LdapConfig) entryID(e *ldap.Entry) string {
	names := []string{c.AttrUID}
	if c.AttrUID == "" {
		names = []string{"objectGUID", "entryUUID"}
	}
	for _, name := range names {
		raw := e.GetEqualFoldRawAttributeValue(name)
		if len(raw) == 0 {
			continue
		}
		if strings.EqualFold(name, "objectGUID") || !utf8.Valid(raw) {
			return hex.EncodeToString(raw)
		}
		return strings.TrimSpace(string(raw))
	}
	return ""
}

func (c LdapConfig) toEntry(e *ldap.Entry) LdapEntry {
	return LdapEntry{
		DN:       e.DN,
		Username: strings.TrimSpace(e.GetEqualFoldAttributeValue(c.AttrUsername)),
		Nickname: strings.TrimSpace(e.GetEqualFoldAttributeValue(c.AttrNickname)),
		Mail:     strings.TrimSpace(e.GetEqualFoldAttributeValue(c.AttrMail)),
		ID:       c.entryID(e),
	}
}

func dialLdap(c LdapConfig) (ldapConn, error) {
	u, err := url.Parse(c.URL)
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: c.SkipVerify, MinVersion: tls.VersionTLS12}
	conn, err := ldap.DialURL(c.URL, ldap.DialWithDialer(&net.Dialer{Timeout: ldapTimeout}), ldap.DialWithTLSConfig(tlsConfig))
	if err != nil {
		return nil, fmt.Errorf("连接 LDAP 服务器失败：%w", err)
	}
	conn.SetTimeout(ldapTimeout)
	if c.StartTLS && u.Scheme == "ldap" {
		if err := conn.StartTLS(tlsConfig); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("LDAP StartTLS 失败：%w", err)
		}
	}
	return conn, nil
}

// connect 连接并以服务账号绑定
func (c LdapConfig) connect() (ldapConn, error) {
	conn, err := ldapDial(c)
	if err != nil {
		return nil, err
	}
	if c.BindDN != "" {
		// 服务账号密码为空时 LDAP 会按匿名绑定处理并返回成功，这里直接拒绝
		if c.BindPassword == "" {
			_ = conn.Close()
			return nil, errors.New("请填写 LDAP 绑定密码")
		}
		if err := conn.Bind(c.BindDN, c.BindPassword); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("LDAP 服务账号绑定失败：%w", err)
		}
	}
	return conn, nil
}

// findUser 按登录名搜索，必须恰好找到一个条目
func (c LdapConfig) findUser(conn ldapConn, username string) (LdapEntry, error) {
	return c.findOne(conn, c.userFilter(username))
}

// findOne 按过滤器搜索，要求恰好一个结果
func (c LdapConfig) findOne(conn ldapConn, filter string) (LdapEntry, error) {
	req := ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2, int(ldapTimeout/time.Second), false, filter, c.attributes(), nil)
	res, err := conn.Search(req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return LdapEntry{}, errors.New("LDAP 中匹配到多个用户")
		}
		return LdapEntry{}, fmt.Errorf("LDAP 搜索失败：%w", err)
	}
	switch len(res.Entries) {
	case 0:
		return LdapEntry{}, errors.New("LDAP 中没有该用户")
	case 1:
	default:
		return LdapEntry{}, errors.New("LDAP 中匹配到多个用户")
	}
	e := c.toEntry(res.Entries[0])
	if e.Username == "" {
		return LdapEntry{}, fmt.Errorf("LDAP 用户缺少登录名属性 %s", c.AttrUsername)
	}
	if e.ID == "" {
		return LdapEntry{}, errors.New("LDAP 用户缺少唯一标识属性（objectGUID / entryUUID），请在高级选项中指定")
	}
	return e, nil
}

// idFilter 按唯一标识查找条目的过滤器，同时要满足用户过滤器（登录名换成通配符），
// 被过滤器排除的目录用户（如已停用）照样找不到。
// 唯一标识按 entryID 的规则存储：objectGUID 和自定义属性里非 UTF-8 的二进制值是十六进制，搜索时还原成 \xx 转义的字节；
// 其他值（entryUUID 等）是原文，用 ldap.EscapeFilter 转义。
func (c LdapConfig) idFilter(id string) (string, error) {
	attrs := []string{c.AttrUID}
	if c.AttrUID == "" {
		attrs = []string{"objectGUID", "entryUUID"}
	}
	raw, hexErr := hex.DecodeString(id)
	var parts []string
	for _, a := range attrs {
		binary := strings.EqualFold(a, "objectGUID")
		if hexErr == nil && len(raw) > 0 && (binary || (c.AttrUID != "" && !utf8.Valid(raw))) {
			parts = append(parts, "("+a+"="+escapeFilterBytes(raw)+")")
		}
		if !binary {
			parts = append(parts, "("+a+"="+ldap.EscapeFilter(id)+")")
		}
	}
	switch len(parts) {
	case 0:
		return "", errors.New("账号的外部唯一标识无效")
	case 1:
		return "(&" + c.allUsersFilter() + parts[0] + ")", nil
	default:
		return "(&" + c.allUsersFilter() + "(|" + strings.Join(parts, "") + "))", nil
	}
}

// escapeFilterBytes 二进制值在过滤器里逐字节写成 \xx
func escapeFilterBytes(b []byte) string {
	var sb strings.Builder
	for _, x := range b {
		fmt.Fprintf(&sb, `\%02x`, x)
	}
	return sb.String()
}

// AuthenticateByID 按账号绑定的外部唯一标识找到目录条目，再以该条目的 DN 和密码绑定。
// 用于再次验证已绑定账号的密码（生成 API 令牌、内置 SSH 等）：本地用户名可能因重名没有跟随目录改名，
// 按本地用户名搜索会找不到或找到别人。
func (s *ldapService) AuthenticateByID(id, password string) (LdapEntry, error) {
	if password == "" || strings.TrimSpace(id) == "" {
		return LdapEntry{}, errors.New("LDAP 登录密码为空")
	}
	cfg, err := s.LoadConfig()
	if err != nil {
		return LdapEntry{}, err
	}
	if err := cfg.normalize(); err != nil {
		return LdapEntry{}, err
	}
	filter, err := cfg.idFilter(id)
	if err != nil {
		return LdapEntry{}, err
	}
	conn, err := cfg.connect()
	if err != nil {
		return LdapEntry{}, err
	}
	defer func() { _ = conn.Close() }()
	entry, err := cfg.findOne(conn, filter)
	if err != nil {
		return LdapEntry{}, err
	}
	// 过滤器里有多个候选属性时，确认找到的正是这个标识
	if entry.ID != id {
		return LdapEntry{}, ErrExternalIdentity
	}
	if err := conn.Bind(entry.DN, password); err != nil {
		return LdapEntry{}, errors.New("LDAP 密码不正确")
	}
	return entry, nil
}

// Authenticate 用服务账号找到用户，再以该用户的 DN 和密码绑定。
// 返回的 error 是写给登录日志的原因，给用户看的提示统一用 ErrExternalAuth。
func (s *ldapService) Authenticate(username, password string) (LdapEntry, error) {
	// 空密码的绑定是“未认证绑定”，多数服务器会返回成功，必须在任何连接之前拒绝
	if password == "" || strings.TrimSpace(username) == "" {
		return LdapEntry{}, errors.New("LDAP 登录密码为空")
	}
	cfg, err := s.LoadConfig()
	if err != nil {
		return LdapEntry{}, err
	}
	if err := cfg.normalize(); err != nil {
		return LdapEntry{}, err
	}
	conn, err := cfg.connect()
	if err != nil {
		return LdapEntry{}, err
	}
	defer func() { _ = conn.Close() }()
	entry, err := cfg.findUser(conn, username)
	if err != nil {
		return LdapEntry{}, err
	}
	if err := conn.Bind(entry.DN, password); err != nil {
		return LdapEntry{}, errors.New("LDAP 密码不正确")
	}
	return entry, nil
}

// Available 已开启 LDAP 登录
func (s *ldapService) Available() bool {
	return s.Enabled()
}

// Login LDAP 登录：认证通过后按目录里的登录名映射账号（规则见 ResolveExternalUser）
func (s *ldapService) Login(username, password string) (ExternalLogin, error) {
	if !s.Enabled() {
		return ExternalLogin{}, errors.New("LDAP 登录未开启")
	}
	entry, err := s.Authenticate(username, password)
	if err != nil {
		return ExternalLogin{}, err
	}
	return ResolveExternalUser(entry.identity(), s.JIT())
}

// LdapTestResult 测试连接的结果
type LdapTestResult struct {
	Count  int         `json:"count"`  // 过滤器匹配到的用户数
	Sample []LdapEntry `json:"sample"` // 前几个用户
}

// Test 以服务账号绑定并列出过滤器匹配的用户
func (s *ldapService) Test(cfg LdapConfig) (LdapTestResult, error) {
	if err := cfg.normalize(); err != nil {
		return LdapTestResult{}, err
	}
	entries, err := cfg.listUsers()
	if err != nil {
		return LdapTestResult{}, err
	}
	r := LdapTestResult{Count: len(entries), Sample: []LdapEntry{}}
	for i := 0; i < len(entries) && i < 5; i++ {
		r.Sample = append(r.Sample, entries[i])
	}
	return r, nil
}

func (c LdapConfig) listUsers() ([]LdapEntry, error) {
	conn, err := c.connect()
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	req := ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, 60, false, c.allUsersFilter(), c.attributes(), nil)
	res, err := conn.SearchWithPaging(req, ldapPageSize)
	if err != nil {
		return nil, fmt.Errorf("LDAP 搜索失败：%w", err)
	}
	entries := make([]LdapEntry, 0, len(res.Entries))
	for _, e := range res.Entries {
		if entry := c.toEntry(e); entry.Username != "" && entry.ID != "" {
			entries = append(entries, entry)
		}
	}
	return entries, nil
}

// LdapSyncResult 同步结果
type LdapSyncResult struct {
	Created  int      `json:"created"`
	Updated  int      `json:"updated"`
	Disabled int      `json:"disabled"`
	Skipped  int      `json:"skipped"` // 与本地或 OIDC 账号同名而跳过
	Renamed  int      `json:"renamed"` // 跟随目录改了本地用户名
	Failed   int      `json:"failed"`
	Errors   []string `json:"errors"`
	Notes    []string `json:"notes"` // 改名及改名冲突的说明
}

// Sync 按过滤器同步目录用户：新用户创建为普通用户，已有的 LDAP 用户更新昵称和邮箱；
// 目录中已不存在的 LDAP 用户停用（不删除：会话与日志仍引用它们）。停用的用户不会自动重新启用。
func (s *ldapService) Sync() (LdapSyncResult, error) {
	if !s.syncMu.TryLock() {
		return LdapSyncResult{}, errors.New("LDAP 同步正在进行，请稍后再试")
	}
	defer s.syncMu.Unlock()
	if !s.Enabled() {
		return LdapSyncResult{}, errors.New("LDAP 登录未开启")
	}
	cfg, err := s.LoadConfig()
	if err != nil {
		return LdapSyncResult{}, err
	}
	if err := cfg.normalize(); err != nil {
		return LdapSyncResult{}, err
	}
	entries, err := cfg.listUsers()
	if err != nil {
		return LdapSyncResult{}, err
	}
	s.lastSync.Store(time.Now().Unix())
	return syncLdapEntries(entries)
}

func syncLdapEntries(entries []LdapEntry) (LdapSyncResult, error) {
	r := LdapSyncResult{Errors: []string{}, Notes: []string{}}
	// 一个用户都没有多半是过滤器或搜索起点写错了，不能因此停用全部 LDAP 用户
	if len(entries) == 0 {
		return r, errors.New("目录中没有找到任何用户，未做任何修改")
	}
	ctx := context.TODO()
	// 目录中仍存在的账号（按本地账号 ID 记录），以及见过的外部身份；与登录时同样按外部身份、再按规范化的用户名匹配
	present := map[string]bool{}
	seenIDs := map[string]bool{}
	fail := func(username string, err error) {
		r.Failed++
		if len(r.Errors) < 20 {
			r.Errors = append(r.Errors, username+": "+err.Error())
		}
	}
	for _, e := range entries {
		if seenIDs[e.ID] {
			continue
		}
		seenIDs[e.ID] = true
		id := e.identity()
		name, err := normalizeExternalUsername(id.Username)
		if err != nil {
			fail(e.Username, err)
			continue
		}
		id.Username = name
		u, err := matchExternalUser(ctx, id)
		switch {
		case errors.Is(err, ErrExternalConflict), errors.Is(err, ErrExternalIdentity):
			r.Skipped++
		case err == nil:
			present[u.ID] = true
			if u.Renamed {
				r.Renamed++
			}
			if u.Note != "" && len(r.Notes) < 20 {
				r.Notes = append(r.Notes, u.Note)
			}
			nick := e.Nickname
			if nick == "" {
				nick = u.Username
			}
			if nick == u.Nickname && e.Mail == u.Mail {
				continue
			}
			if err := repository.UserRepository.UpdateProfile(ctx, u.ID, nick, e.Mail); err != nil {
				fail(e.Username, err)
				continue
			}
			r.Updated++
		case isNotFound(err):
			// 同步是管理员显式的操作，不受“首次登录自动创建账号”开关控制，目录里的用户都会建好
			nu, err := createExternalUser(id)
			if err != nil {
				fail(e.Username, err)
				continue
			}
			present[nu.ID] = true
			r.Created++
		default:
			fail(e.Username, err)
		}
	}
	users, err := repository.UserRepository.FindBySource(ctx, nt.SourceLdap)
	if err != nil {
		return r, err
	}
	for _, u := range users {
		if present[u.ID] || u.Status == nt.StatusDisabled {
			continue
		}
		if err := UserService.UpdateStatusById(u.ID, nt.StatusDisabled); err != nil {
			fail(u.Username, err)
			continue
		}
		r.Disabled++
	}
	return r, nil
}

// ScheduledSync 定时同步：由后台每隔几分钟调用一次，到了设置的间隔才真正同步
func (s *ldapService) ScheduledSync() {
	hours := PropertyService.Int(PropLdapSyncInterval, 0, 0, 24*30)
	if hours == 0 || !s.Enabled() {
		return
	}
	last := s.lastSync.Load()
	if last == 0 {
		// 启动后先等一个间隔，避免每次重启都同步
		s.lastSync.Store(time.Now().Unix())
		return
	}
	if time.Since(time.Unix(last, 0)) < time.Duration(hours)*time.Hour {
		return
	}
	r, err := s.Sync()
	if err != nil {
		log.Warn("LDAP 定时同步失败", log.NamedError("err", err))
		return
	}
	log.Info("LDAP 定时同步完成", log.Int("created", r.Created), log.Int("updated", r.Updated),
		log.Int("disabled", r.Disabled), log.Int("skipped", r.Skipped), log.Int("failed", r.Failed))
}

func (e LdapEntry) identity() ExternalIdentity {
	return ExternalIdentity{Source: nt.SourceLdap, Issuer: ldapIssuer, ID: e.ID, Username: e.Username, Nickname: e.Nickname, Mail: e.Mail}
}
