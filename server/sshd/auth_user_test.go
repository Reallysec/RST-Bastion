// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package sshd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"strings"
	"testing"
	"time"
	"unsafe"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"
)

func newLoginUser(t *testing.T, name, password string) *model.User {
	t.Helper()
	hash, err := utils.Encoder.Encode([]byte(password))
	if err != nil {
		t.Fatal(err)
	}
	u := &model.User{ID: utils.UUID(), Username: name, Password: string(hash), Type: nt.TypeUser, Status: nt.StatusEnabled, Created: common.NowJsonTime()}
	if err := repository.UserRepository.Create(tctx, u); err != nil {
		t.Fatal(err)
	}
	if err := service.OrgService.JoinOnCreate(tctx, u.ID, orgctx.DefaultOrgID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.UserRepository.DeleteById(tctx, u.ID) })
	return u
}

// 客户端可以在一条连接上换用户名重试：不能用自己的密码以别人的身份登录
func TestAuthUserCannotChange(t *testing.T) {
	suffix := utils.UUID()[:8]
	mallory := newLoginUser(t, "ma-"+suffix, "mallory-pass")
	victim := newLoginUser(t, "vi-"+suffix, "victim-pass")

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	srv := &ssh.Server{Handler: Sshd.sessionHandler, HostSigners: []ssh.Signer{hostKey}}
	for _, o := range []ssh.Option{ssh.PasswordAuth(Sshd.passwordAuth), ssh.PublicKeyAuth(Sshd.publicKeyAuth), ssh.WrapConn(Sshd.connCallback)} {
		if err := srv.SetOption(o); err != nil {
			t.Fatal(err)
		}
	}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })

	// x/crypto 的客户端每次重试都用同一个用户名，这里在第二次尝试前改写它的内容
	name := []byte(mallory.Username)
	attempt := 0
	c, err := gossh.Dial("tcp", l.Addr().String(), &gossh.ClientConfig{
		User: unsafe.String(&name[0], len(name)),
		Auth: []gossh.AuthMethod{gossh.RetryableAuthMethod(gossh.PasswordCallback(func() (string, error) {
			attempt++
			if attempt == 1 {
				return "wrong", nil
			}
			copy(name, victim.Username)
			return "mallory-pass", nil
		}), 2)},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		return // 认证阶段就拒绝也可以
	}
	defer func() { _ = c.Close() }()
	s, err := c.NewSession()
	if err != nil {
		return
	}
	out, _ := s.StdoutPipe()
	_ = s.RequestPty("xterm", 40, 120, gossh.TerminalModes{})
	_ = s.Shell()
	time.AfterFunc(3*time.Second, func() { _ = c.Close() })
	b, _ := io.ReadAll(io.LimitReader(out, 4096))
	logs, _, err := repository.LoginLogRepository.Find(context.TODO(), 1, 10, victim.Username, "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range logs {
		if row.State == "1" {
			t.Fatalf("以他人身份登录成功：%q", strings.TrimSpace(string(b)))
		}
	}
	if strings.Contains(string(b), "我的资产") {
		t.Fatalf("以他人身份进入菜单：%q", b)
	}
}
