// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
)

// AuditForwardService 把审计记录按 RFC 5424 发到日志服务器。
//
// 日志写入时同时写一条待发记录（repository.AuditOutbox），后台协程按写入顺序发送，成功后删除。
// 目标不可用时按退避重试，不影响登录、会话和本地审计。Syslog 没有应答：UDP 会丢；TCP、TLS 在断线瞬间
// 也可能丢失或重复少量记录，每条都带唯一的 id，接收端可以去重。
var AuditForwardService = &auditForwardService{wake: make(chan struct{}, 1)}

const (
	propForwardPrefix = "audit-forward-"

	PropForwardEnable   = propForwardPrefix + "enable"
	PropForwardHost     = propForwardPrefix + "host"
	PropForwardPort     = propForwardPrefix + "port"
	PropForwardProtocol = propForwardPrefix + "protocol" // udp / tcp / tls
	PropForwardKinds    = propForwardPrefix + "kinds"    // 逗号分隔，见 repository.AuditKinds
	PropForwardCA       = propForwardPrefix + "ca"       // TLS 校验用的 CA 证书（PEM），空表示用系统信任的 CA
)

const (
	forwardMaxPending = 100_000
	forwardBatch      = 200
	forwardTimeout    = 10 * time.Second
	forwardMaxBackoff = 5 * time.Minute
	// 连续失败多久后通知管理员
	forwardAlertAfter = 10 * time.Minute
)

type auditForwardService struct {
	wake      chan struct{}
	startOnce sync.Once

	mu       sync.Mutex
	cfg      ForwardConfig
	gen      int // 配置每变一次加一：正在使用旧配置的连接据此重连
	status   ForwardStatus
	failFrom time.Time
	alerted  bool
}

// ForwardConfig 外发目标
type ForwardConfig struct {
	Enabled  bool     `json:"-"`
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Protocol string   `json:"protocol"`
	CA       string   `json:"ca"`
	Kinds    []string `json:"-"`
}

// ForwardStatus 外发状态。Dropped 是本次启动以来因积压过多丢弃的数量
type ForwardStatus struct {
	Enabled     bool            `json:"enabled"`
	Pending     int64           `json:"pending"`
	Dropped     int64           `json:"dropped"`
	LastSuccess common.JsonTime `json:"lastSuccess"`
	LastError   string          `json:"lastError"`
}

// ForwardConfigFrom 由配置项的值构造
func ForwardConfigFrom(get func(name string) string) ForwardConfig {
	port, _ := strconv.Atoi(strings.TrimSpace(get(PropForwardPort)))
	cfg := ForwardConfig{Enabled: get(PropForwardEnable) == "true", Host: strings.TrimSpace(get(PropForwardHost)), Port: port,
		Protocol: get(PropForwardProtocol), CA: strings.TrimSpace(get(PropForwardCA))}
	for _, k := range strings.Split(get(PropForwardKinds), ",") {
		if k = strings.TrimSpace(k); k != "" {
			cfg.Kinds = append(cfg.Kinds, k)
		}
	}
	return cfg
}

// Validate 检查目标地址和证书，不建立连接
func (c ForwardConfig) Validate() error {
	if c.Host == "" || strings.ContainsAny(c.Host, " /") {
		return errors.New("请填写日志服务器地址")
	}
	if c.Port < 1 || c.Port > 65535 {
		return errors.New("端口必须在 1 到 65535 之间")
	}
	if !slices.Contains([]string{"udp", "tcp", "tls"}, c.Protocol) {
		return errors.New("传输协议只能是 UDP、TCP 或 TLS")
	}
	if c.Protocol == "tls" && c.CA != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(c.CA)) {
		return errors.New("CA 证书不是有效的 PEM 格式")
	}
	return nil
}

// ValidateEnabled 开启外发时的完整检查
func (c ForwardConfig) ValidateEnabled() error {
	if err := c.Validate(); err != nil {
		return err
	}
	if len(c.Kinds) == 0 {
		return errors.New("请至少选择一类要外发的日志")
	}
	for _, k := range c.Kinds {
		if !slices.Contains(repository.AuditKinds, k) {
			return errors.New("要外发的日志类别不正确")
		}
	}
	return nil
}

// Reload 读取配置并应用：启动时、保存设置后调用
func (s *auditForwardService) Reload() {
	cfg := ForwardConfigFrom(func(name string) string { return PropertyService.String(name, "") })
	if cfg.Enabled && cfg.ValidateEnabled() != nil {
		cfg.Enabled = false
	}
	if cfg.Enabled {
		repository.AuditOutboxRepository.SetKinds(cfg.Kinds)
	} else {
		repository.AuditOutboxRepository.SetKinds(nil)
		// 关闭后不再发送，积压的记录没有用处；原日志仍在本系统里
		if _, err := repository.AuditOutboxRepository.Trim(orgctx.Background(), 0); err != nil {
			log.Error("清理待外发日志失败", log.NamedError("err", err))
		}
	}
	s.mu.Lock()
	s.cfg = cfg
	s.gen++
	s.status.LastError, s.failFrom, s.alerted = "", time.Time{}, false
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *auditForwardService) current() (ForwardConfig, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg, s.gen
}

// Status 当前状态
func (s *auditForwardService) Status() (ForwardStatus, error) {
	n, err := repository.AuditOutboxRepository.Count(orgctx.Background())
	if err != nil {
		return ForwardStatus{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status
	st.Enabled, st.Pending = s.cfg.Enabled, n
	return st, nil
}

// Start 应用配置并启动后台发送
func (s *auditForwardService) Start() {
	s.startOnce.Do(func() {
		s.Reload()
		go s.run()
	})
}

func (s *auditForwardService) run() {
	var conn *syslogConn
	connGen, failures := -1, 0
	wait := func(d time.Duration) {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
		case <-s.wake:
			failures = 0
		}
	}
	for {
		cfg, gen := s.current()
		if conn != nil && gen != connGen {
			conn.Close()
			conn = nil
		}
		if !cfg.Enabled {
			wait(time.Minute)
			continue
		}
		var n int
		var err error
		if conn == nil {
			conn, err = dialSyslog(cfg)
			connGen = gen
		}
		if err == nil {
			n, err = s.sendBatch(conn)
		}
		if err != nil {
			if conn != nil {
				conn.Close()
				conn = nil
			}
			s.failed(gen, err)
			failures++
			wait(forwardBackoff(failures))
			continue
		}
		failures = 0
		if n > 0 {
			s.succeeded(gen)
		}
		if n < forwardBatch {
			wait(2 * time.Second)
		}
	}
}

func forwardBackoff(failures int) time.Duration {
	d := 2 * time.Second
	for i := 1; i < failures && d < forwardMaxBackoff; i++ {
		d *= 2
	}
	return min(d, forwardMaxBackoff)
}

// sendBatch 发送最早的一批，返回发送的数量。中途失败时已发出的部分照样删除，避免重发
func (s *auditForwardService) sendBatch(conn *syslogConn) (int, error) {
	items, err := repository.AuditOutboxRepository.Next(orgctx.Background(), forwardBatch)
	if err != nil {
		return 0, err
	}
	if len(items) == 0 {
		// 空闲时也检查连接，对端重启后不必等到下一条日志才发现
		return 0, conn.Check()
	}
	if err := conn.Check(); err != nil {
		return 0, err
	}
	names := auditNames{}
	var done []int64
	var sendErr error
	for _, it := range items {
		if sendErr = conn.Send(names.message(it)); sendErr != nil {
			break
		}
		done = append(done, it.ID)
	}
	if err := repository.AuditOutboxRepository.DeleteByIds(orgctx.Background(), done); err != nil {
		return len(done), fmt.Errorf("删除已外发的日志失败：%w", err)
	}
	return len(done), sendErr
}

func (s *auditForwardService) succeeded(gen int) {
	s.mu.Lock()
	recovered := false
	if gen == s.gen {
		s.status.LastSuccess, s.status.LastError = common.NowJsonTime(), ""
		recovered = s.alerted
		s.failFrom, s.alerted = time.Time{}, false
	}
	s.mu.Unlock()
	if recovered {
		s.notify("审计日志外发已恢复", "审计日志已恢复发送到日志服务器，积压的记录会按顺序补发。")
	}
}

func (s *auditForwardService) failed(gen int, err error) {
	dropped, trimErr := repository.AuditOutboxRepository.Trim(orgctx.Background(), forwardMaxPending)
	if trimErr != nil {
		log.Error("清理待外发日志失败", log.NamedError("err", trimErr))
	}
	s.mu.Lock()
	s.status.Dropped += dropped
	alert := false
	if gen == s.gen {
		s.status.LastError = err.Error()
		if s.failFrom.IsZero() {
			s.failFrom = time.Now()
			log.Warn("审计日志外发失败，将自动重试", log.NamedError("err", err))
		}
		if !s.alerted && time.Since(s.failFrom) >= forwardAlertAfter {
			s.alerted, alert = true, true
		}
	}
	s.mu.Unlock()
	if alert {
		s.notify("审计日志外发失败", "审计日志已连续 10 分钟无法发送到日志服务器，请检查系统设置中的「日志外发」。")
	}
}

func (s *auditForwardService) notify(title, content string) {
	NotificationService.Notify([]string{SuperAdminID}, Message{Event: EventAuditForward, Title: title, Content: content, Link: "/settings?tab=audit-forward"})
}

// SendTest 用给定的配置发送一条测试日志
func (s *auditForwardService) SendTest(cfg ForwardConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	conn, err := dialSyslog(cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	now := time.Now()
	body, _ := json.Marshal(map[string]string{"kind": "test", "time": now.Format(time.RFC3339Nano), "message": "RST Bastion test message"})
	return conn.Send(syslogMessage("test", 6, now, body))
}

// ---------------------------------------------------------------- 消息

// auditNames 一批记录里用到的用户、资产名称
type auditNames map[string]string

func (n auditNames) lookup(key string, find func() string) string {
	if v, ok := n[key]; ok {
		return v
	}
	v := find()
	n[key] = v
	return v
}

func (n auditNames) message(it model.AuditOutbox) []byte {
	fields := map[string]interface{}{}
	dec := json.NewDecoder(strings.NewReader(it.Payload))
	dec.UseNumber()
	if err := dec.Decode(&fields); err != nil {
		fields = map[string]interface{}{"kind": it.Kind, "raw": it.Payload}
	}
	ctx := orgctx.Background()
	if id, _ := fields["userId"].(string); id != "" {
		if _, ok := fields["username"]; !ok {
			fields["username"] = n.lookup("u"+id, func() string {
				u, _ := repository.UserRepository.FindById(ctx, id)
				return u.Username
			})
		}
	}
	if id, _ := fields["assetId"].(string); id != "" {
		fields["assetName"] = n.lookup("a"+id, func() string {
			a, _ := repository.AssetRepository.FindById(ctx, id)
			return a.Name
		})
	}
	severity := 6 // info
	if fields["success"] == false || fields["blocked"] == true {
		severity = 4 // warning
	}
	at, err := time.Parse(time.RFC3339Nano, fmt.Sprint(fields["time"]))
	if err != nil {
		at = it.Created.Time
	}
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(fields)
	return syslogMessage(it.Kind, severity, at, bytes.TrimSpace(body.Bytes()))
}

var syslogHostname = sync.OnceValue(func() string {
	h, _ := os.Hostname()
	// HOSTNAME 只能是可见 ASCII 字符
	h = strings.Map(func(r rune) rune {
		if r <= ' ' || r > '~' {
			return -1
		}
		return r
	}, h)
	if h == "" {
		return "-"
	}
	return h[:min(len(h), 255)]
})

// syslogMessage RFC 5424 消息，facility 13（日志审计）。body 是 JSON，其中的换行和控制字符已转义，
// 不会被接收端当成另一条日志
func syslogMessage(kind string, severity int, at time.Time, body []byte) []byte {
	head := fmt.Sprintf("<%d>1 %s %s rst-bastion - %s - ", 13*8+severity, at.Format("2006-01-02T15:04:05.000000Z07:00"), syslogHostname(), kind)
	return append([]byte(head), body...)
}

// ---------------------------------------------------------------- 连接

type syslogConn struct {
	net.Conn
	stream bool
}

func dialSyslog(cfg ForwardConfig) (*syslogConn, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	d := &net.Dialer{Timeout: forwardTimeout, KeepAlive: 30 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), forwardTimeout)
	defer cancel()
	switch cfg.Protocol {
	case "udp":
		c, err := d.DialContext(ctx, "udp", addr)
		if err != nil {
			return nil, err
		}
		return &syslogConn{Conn: c}, nil
	case "tcp":
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		return &syslogConn{Conn: c, stream: true}, nil
	case "tls":
		conf := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.Host}
		if cfg.CA != "" {
			conf.RootCAs = x509.NewCertPool()
			if !conf.RootCAs.AppendCertsFromPEM([]byte(cfg.CA)) {
				return nil, errors.New("CA 证书不是有效的 PEM 格式")
			}
		}
		c, err := (&tls.Dialer{NetDialer: d, Config: conf}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		return &syslogConn{Conn: c, stream: true}, nil
	}
	return nil, errors.New("传输协议只能是 UDP、TCP 或 TLS")
}

// Send 发送一条。TCP、TLS 用 RFC 6587 / 5425 的长度前缀分帧
func (c *syslogConn) Send(msg []byte) error {
	if c.stream {
		msg = append([]byte(strconv.Itoa(len(msg))+" "), msg...)
	}
	if err := c.SetWriteDeadline(time.Now().Add(forwardTimeout)); err != nil {
		return err
	}
	_, err := c.Write(msg)
	return err
}

// Check 对端是否已关闭连接。往已关闭的 TCP 连接写第一次不会报错，日志会丢，所以每批发送前先读一次
func (c *syslogConn) Check() error {
	if !c.stream {
		return nil
	}
	if err := c.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
		return err
	}
	_, err := c.Read(make([]byte, 256))
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		return nil
	}
	if errors.Is(err, io.EOF) {
		return errors.New("日志服务器关闭了连接")
	}
	return err
}
