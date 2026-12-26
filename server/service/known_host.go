// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/common/term"
	"next-terminal/server/env"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"

	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
)

var KnownHostService = new(knownHostService)

type knownHostService struct{}

// 同一目标的首次连接并发时只记录一次
var knownHostMu sync.Mutex

func init() {
	term.HostKeyVerifier = KnownHostService.Callback
	term.HostKeyAlgorithmsFor = KnownHostService.Algorithms
	term.HostKeyTypeMissing = KnownHostService.KeyTypeMissing
}

// libssh2HostKeyOrder 与 guacd 使用的 libssh2 的主机密钥算法偏好顺序一致。
// 图形化 SSH 由 guacd 自己连接目标，校验的是 Bastion 记录的密钥（host-key 参数）：首次记录时按同样的顺序协商，
// 记下的就是 guacd 之后会收到的那一种密钥（Go 默认把 RSA 排在 Ed25519 前面，与 libssh2 不同）。
var libssh2HostKeyOrder = []string{
	ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoED25519,
	ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA,
}

// Algorithms 已记录主机密钥时只协商这种密钥（否则服务器同时有多种密钥时可能收到另一种而被误判为变化）；
// 未记录时按 libssh2 的顺序协商
func (s knownHostService) Algorithms(id string) []string {
	known, ok := s.Get(id)
	if !ok {
		return libssh2HostKeyOrder
	}
	if known.KeyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{known.KeyType}
}

// GuacdHostKey 返回 guacd 的 host-key 参数（OpenSSH known_hosts 格式），未记录时返回空。
// 本版本之前记录的密钥按 Go 默认顺序协商（RSA 优先），目标同时有 Ed25519/ECDSA 时 guacd 会收到另一种而拒绝连接，
// 所以旧记录不交给 guacd（仍由 Bastion 在 guacd 连接前校验）；管理员重置后按新顺序重新记录即可由 guacd 一并校验。
func (s knownHostService) GuacdHostKey(id, host string, port int) string {
	known, ok := s.Get(id)
	if !ok || known.PublicKey == "" || known.NegotiationVersion < model.KnownHostNegotiationLibssh2 {
		return ""
	}
	if port != 22 {
		host = fmt.Sprintf("[%s]:%d", host, port)
	}
	return host + " " + known.PublicKey
}

// ErrHostKeyChanged 目标机的主机密钥与首次连接时记录的不一致
var ErrHostKeyChanged = errors.New("目标主机的 SSH 主机密钥与首次连接时记录的不一致，可能遭到中间人攻击，已拒绝连接。" +
	"如确认目标机已重装或更换了密钥，请管理员在资产或接入网关的操作菜单「主机密钥」中核对后重置")

// Callback 首次连接时记录主机密钥，之后必须一致
func (s knownHostService) Callback(id string) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		knownHostMu.Lock()
		defer knownHostMu.Unlock()
		db := env.GetDB()
		var known model.KnownHost
		err := db.Where("id = ?", id).First(&known).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			item := model.KnownHost{
				ID:          id,
				KeyType:     key.Type(),
				PublicKey:   strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
				Fingerprint: ssh.FingerprintSHA256(key),
				Address:     hostname,
				Created:     common.NowJsonTime(),

				NegotiationVersion: model.KnownHostNegotiationLibssh2,
			}
			if err := db.Create(&item).Error; err != nil {
				return err
			}
			log.Info("记录 SSH 主机密钥", log.String("id", id), log.String("fingerprint", item.Fingerprint))
			return nil
		}
		if err != nil {
			return err
		}
		stored, _, _, _, err := ssh.ParseAuthorizedKey([]byte(known.PublicKey))
		if err != nil || !bytes.Equal(stored.Marshal(), key.Marshal()) {
			s.recordMismatch(id, hostname, known.Fingerprint, ssh.FingerprintSHA256(key))
			return ErrHostKeyChanged
		}
		return nil
	}
}

// 同一目标的告警邮件一小时最多一封，避免重试连接时刷屏
var (
	alertMu   sync.Mutex
	lastAlert = map[string]time.Time{}
)

// alert 主机密钥不一致时邮件通知超级管理员（配置了邮箱服务和管理员邮箱时）
func (s knownHostService) alert(id, address, known, got string) {
	alertMu.Lock()
	if t, ok := lastAlert[id]; ok && time.Since(t) < time.Hour {
		alertMu.Unlock()
		return
	}
	lastAlert[id] = time.Now()
	alertMu.Unlock()

	admin, err := repository.UserRepository.FindById(context.TODO(), SuperAdminID)
	if err != nil || admin.Mail == "" {
		return
	}
	target := id
	kind, targetId, _ := strings.Cut(id, ":")
	switch kind {
	case "asset":
		if a, err := repository.AssetRepository.FindById(orgctx.Background(), targetId); err == nil {
			target = "资产 " + a.Name
		}
	case "gateway":
		if g, err := repository.GatewayRepository.FindById(orgctx.Background(), targetId); err == nil {
			target = "接入网关 " + g.Name
		}
	}
	text := fmt.Sprintf("%s 的 SSH 主机密钥与首次连接时记录的不一致，连接已被拒绝。\n\n"+
		"连接地址：%s\n记录的指纹：%s\n本次收到的指纹：%s\n时间：%s\n\n"+
		"可能遭到中间人攻击。如确认目标机已重装或更换了密钥，请在控制台的「主机密钥」中核对后重置。",
		target, address, known, got, time.Now().Format("2006-01-02 15:04:05"))
	MailService.SendMail(admin.Mail, "SSH 主机密钥不一致："+target, text)
}

// recordMismatch 记下被拒绝的连接（管理员在「主机密钥」中查看）并告警
func (s knownHostService) recordMismatch(id, address, known, got string) {
	log.Warn("SSH 主机密钥不一致，拒绝连接", log.String("id", id), log.String("address", address),
		log.String("known", known), log.String("got", got))
	_ = env.GetDB().Model(&model.KnownHost{}).Where("id = ?", id).Updates(map[string]interface{}{
		"mismatch_fingerprint": got,
		"mismatch_address":     address,
		"mismatch_at":          common.NowJsonTime(),
		"mismatch_count":       gorm.Expr("COALESCE(mismatch_count, 0) + 1"),
	}).Error
	go s.alert(id, address, known, got)
}

// KeyTypeMissing 目标不再提供记录的那种主机密钥（只协商该类型，握手报 no common algorithm）：
// 与密钥变化同样处理——记录、告警并拒绝连接。未记录过时原样返回握手错误
func (s knownHostService) KeyTypeMissing(id, address string, cause error) error {
	known, ok := s.Get(id)
	if !ok {
		return cause
	}
	s.recordMismatch(id, address, known.Fingerprint, "（不再提供 "+known.KeyType+" 密钥）")
	return ErrHostKeyChanged
}

// Reset 清除记录的主机密钥，下次连接时重新记录
func (s knownHostService) Reset(c context.Context, id string) error {
	return env.GetDB().WithContext(c).Where("id = ?", id).Delete(&model.KnownHost{}).Error
}

// Get 读取记录的主机密钥
func (s knownHostService) Get(id string) (model.KnownHost, bool) {
	var known model.KnownHost
	err := env.GetDB().Where("id = ?", id).First(&known).Error
	return known, err == nil
}
