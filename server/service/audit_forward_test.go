// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

// syslogSink 接收长度前缀分帧的消息
func syslogSink(t *testing.T, ln net.Listener) <-chan string {
	t.Helper()
	out := make(chan string, 1000)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					head, err := r.ReadString(' ')
					if err != nil {
						return
					}
					n, err := strconv.Atoi(strings.TrimSpace(head))
					if err != nil {
						out <- "分帧错误：" + head
						return
					}
					buf := make([]byte, n)
					if _, err := io.ReadFull(r, buf); err != nil {
						return
					}
					out <- string(buf)
				}
			}()
		}
	}()
	return out
}

func recv(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("没有收到日志")
		return ""
	}
}

var syslogLine = regexp.MustCompile(`^<(\d+)>1 (\S+) (\S+) rst-bastion - (\S+) - (\{.*\})$`)

func parseSyslog(t *testing.T, m string) (pri, kind string, body map[string]interface{}) {
	t.Helper()
	g := syslogLine.FindStringSubmatch(m)
	if g == nil {
		t.Fatalf("不是 RFC 5424 单行消息：%q", m)
	}
	if _, err := time.Parse(time.RFC3339Nano, g[2]); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(g[5]), &body); err != nil {
		t.Fatal(err)
	}
	return g[1], g[4], body
}

func resetForward(t *testing.T) {
	t.Helper()
	clear := func() {
		repository.AuditOutboxRepository.SetKinds(nil)
		_, _ = repository.AuditOutboxRepository.Trim(tctx, 0)
	}
	clear()
	t.Cleanup(clear)
}

func listenTCP(t *testing.T) (net.Listener, ForwardConfig) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln, ForwardConfig{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Protocol: "tcp"}
}

// 各类日志写入后都产生待发记录，未选择的类别不产生；换行不会拆成两条
func TestAuditForwardKinds(t *testing.T) {
	resetForward(t)
	repository.AuditOutboxRepository.SetKinds(repository.AuditKinds)
	u, a := testUser(t, "fwd"), testAsset(t, "fwd")
	now := common.NowJsonTime()
	id := utils.UUID()
	s := &model.Session{ID: id, Status: nt.NoConnect, Creator: u.ID, AssetId: a.ID, Protocol: nt.SSH}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(repository.SessionRepository.Create(tctx, s))
	t.Cleanup(func() { _ = SessionService.DeleteByIds(tctx, []string{id}) })
	ok, err := repository.SessionRepository.MarkConnected(orgctx.Background(), id, &model.Session{ConnectedTime: now})
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	must(repository.SessionCommandRepository.Create(tctx, &model.SessionCommand{ID: utils.UUID(), SessionId: id, UserId: u.ID, AssetId: a.ID,
		Command: "echo 中文\n<13>1 伪造 <b>", Blocked: true, Created: now}))
	must(repository.DbStatementRepository.Create(tctx, &model.DbStatement{ID: utils.UUID(), SessionId: id, UserId: u.ID, AssetId: a.ID,
		Statement: strings.Repeat("长", 5000), Created: now}))
	must(repository.OperationLogRepository.Create(tctx, &model.OperationLog{ID: utils.UUID(), OrgId: orgctx.DefaultOrgID, Username: "admin", Success: true, Created: now}))
	must(repository.LoginLogRepository.Create(tctx, &model.LoginLog{ID: utils.LongUUID(), Username: "nobody", State: "0", LoginTime: now}))
	must(repository.PasswordChangeLogRepository.Create(tctx, &model.PasswordChangeLog{ID: utils.UUID(), Success: true, Created: now}))
	must(StorageLogService.Save(tctx, a.ID, id, u.ID, "upload", "/tmp/a"))
	SessionService.DisDBSess(id, 0, "用户正常退出")
	SessionService.DisDBSess(id, 0, "重复关闭") // 不再产生记录

	ln, cfg := listenTCP(t)
	ch := syslogSink(t, ln)
	conn, err := dialSyslog(cfg)
	must(err)
	defer conn.Close()
	n, err := AuditForwardService.sendBatch(conn)
	if err != nil || n != 8 {
		t.Fatalf("发送 %d 条：%v", n, err)
	}
	var kinds []string
	got := map[string]map[string]interface{}{}
	for range n {
		pri, kind, body := parseSyslog(t, recv(t, ch))
		if kind == "session" {
			kind += "-" + body["event"].(string)
		}
		kinds = append(kinds, kind)
		got[kind] = body
		if want := map[bool]string{true: "108", false: "110"}[kind == "command" || kind == "login"]; pri != want {
			t.Errorf("%s 的级别是 %s，应为 %s", kind, pri, want)
		}
	}
	if s := strings.Join(kinds, " "); s != "session-start command sql operation login password file session-end" {
		t.Errorf("顺序或类别不对：%s", s)
	}
	if c := got["command"]; c["command"] != "echo 中文\n<13>1 伪造 <b>" || c["username"] != u.Username || c["assetName"] != a.Name {
		t.Errorf("命令内容不对：%v", c)
	}
	if s := got["sql"]; s["truncated"] != true || len(s["statement"].(string)) > 4000 || strings.Trim(s["statement"].(string), "长") != "" {
		t.Error("过长的 SQL 没有正确截断")
	}
	if e := got["session-end"]; e["message"] != "用户正常退出" {
		t.Errorf("断开原因不对：%v", e)
	}
	if left, _ := repository.AuditOutboxRepository.Count(tctx); left != 0 {
		t.Errorf("发送成功后还剩 %d 条", left)
	}

	repository.AuditOutboxRepository.SetKinds([]string{repository.AuditLogin})
	must(StorageLogService.Save(tctx, a.ID, id, u.ID, "upload", "/tmp/b"))
	if left, _ := repository.AuditOutboxRepository.Count(tctx); left != 0 {
		t.Error("没有选择的类别也写入了待发表")
	}
}

func addOutbox(ids ...string) {
	for _, id := range ids {
		repository.AuditOutboxRepository.Add(tctx, repository.AuditLogin, id, common.NowJsonTime(), map[string]interface{}{})
	}
}

// 对端断开后记录留在待发表，重新连上后按顺序补发
func TestAuditForwardRetry(t *testing.T) {
	resetForward(t)
	repository.AuditOutboxRepository.SetKinds([]string{repository.AuditLogin})
	ln, cfg := listenTCP(t)
	conn, err := dialSyslog(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	_ = peer.Close()
	time.Sleep(50 * time.Millisecond)
	addOutbox("1", "2", "3")
	if n, err := AuditForwardService.sendBatch(conn); err == nil || n != 0 {
		t.Fatalf("对端已关闭仍报告发送 %d 条：%v", n, err)
	}
	if left, _ := repository.AuditOutboxRepository.Count(tctx); left != 3 {
		t.Fatalf("应保留 3 条，剩 %d 条", left)
	}
	ch := syslogSink(t, ln)
	again, err := dialSyslog(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if n, err := AuditForwardService.sendBatch(again); err != nil || n != 3 {
		t.Fatalf("补发 %d 条：%v", n, err)
	}
	for _, want := range []string{"1", "2", "3"} {
		if _, _, body := parseSyslog(t, recv(t, ch)); body["id"] != want {
			t.Errorf("补发顺序不对：%v，应为 %s", body["id"], want)
		}
	}
}

func TestAuditOutboxTrim(t *testing.T) {
	resetForward(t)
	repository.AuditOutboxRepository.SetKinds([]string{repository.AuditLogin})
	addOutbox("1", "2", "3", "4", "5")
	if n, err := repository.AuditOutboxRepository.Trim(tctx, 2); err != nil || n != 3 {
		t.Fatalf("丢弃 %d 条：%v", n, err)
	}
	items, _ := repository.AuditOutboxRepository.Next(tctx, 10)
	if len(items) != 2 || !strings.Contains(items[0].Payload, `"id":"4"`) {
		t.Fatalf("应保留最新的两条：%v", items)
	}
	if n, _ := repository.AuditOutboxRepository.Trim(tctx, 2); n != 0 {
		t.Fatalf("没有超出时不应丢弃，丢了 %d 条", n)
	}
}

func selfSigned(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TLS 必须校验证书：不受信任时不发送，填写 CA 后可以发送
func TestAuditForwardTLS(t *testing.T) {
	cert, ca := selfSigned(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	ch := syslogSink(t, ln)
	cfg := ForwardConfig{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Protocol: "tls"}
	if err := AuditForwardService.SendTest(cfg); err == nil {
		t.Fatal("证书不受信任时仍然发送")
	}
	cfg.CA = ca
	if err := AuditForwardService.SendTest(cfg); err != nil {
		t.Fatal(err)
	}
	if _, kind, _ := parseSyslog(t, recv(t, ch)); kind != "test" {
		t.Fatalf("收到 %s", kind)
	}
	// 空闲检查（读超时）之后连接仍可发送
	conn, err := dialSyslog(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for range 3 {
		if err := conn.Check(); err != nil {
			t.Fatal(err)
		}
	}
	if err := conn.Send(syslogMessage("test", 6, time.Now(), []byte("{}"))); err != nil {
		t.Fatal(err)
	}
	recv(t, ch)
}

func TestAuditForwardUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if err := AuditForwardService.SendTest(ForwardConfig{Host: "127.0.0.1", Port: pc.LocalAddr().(*net.UDPAddr).Port, Protocol: "udp"}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	parseSyslog(t, string(buf[:n])) // UDP 每个数据报一条，没有长度前缀
}

func TestForwardConfigValidate(t *testing.T) {
	good := ForwardConfig{Host: "log.example.com", Port: 514, Protocol: "tcp", Kinds: []string{"login"}}
	if err := good.ValidateEnabled(); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(c *ForwardConfig){
		"没有地址":  func(c *ForwardConfig) { c.Host = "" },
		"地址带路径": func(c *ForwardConfig) { c.Host = "http://x/" },
		"端口":    func(c *ForwardConfig) { c.Port = 70000 },
		"协议":    func(c *ForwardConfig) { c.Protocol = "http" },
		"证书":    func(c *ForwardConfig) { c.Protocol, c.CA = "tls", "abc" },
		"没有类别":  func(c *ForwardConfig) { c.Kinds = nil },
		"类别不对":  func(c *ForwardConfig) { c.Kinds = []string{"x"} },
	} {
		c := good
		f(&c)
		if c.ValidateEnabled() == nil {
			t.Errorf("%s 应被拒绝", name)
		}
	}
}
