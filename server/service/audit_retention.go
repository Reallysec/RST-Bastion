// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"os"
	"path"
	"strconv"
	"strings"

	"next-terminal/server/common/orgctx"
	"next-terminal/server/config"
	"next-terminal/server/log"
	"next-terminal/server/repository"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

const (
	// PropRecordingSavedLimit 录像保留天数。到期只删录像文件，会话和命令记录按 PropAuditSavedLimit 保留
	PropRecordingSavedLimit = "session-saved-limit"
	// PropAuditSavedLimit 审计记录（会话、命令记录、SQL 日志）保留天数
	PropAuditSavedLimit = "audit-saved-limit"
	// PropAuditDeleteLocked 禁止手动删除审计记录（会话、登录日志、文件日志）；到期自动清理不受影响
	PropAuditDeleteLocked = "audit-delete-locked"

	defaultAuditSavedDays = 360
)

// parseRetention 保留天数；空、"-" 或无法识别的值都是永久保留（limited 为 false）
func parseRetention(v string) (days int, limited bool) {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

// retentionDays 读取保留天数。读取失败时按永久处理：宁可多留，不能误删
func retentionDays(name string) (int, bool) {
	p, err := repository.PropertyRepository.FindByName(orgctx.Background(), name)
	if err != nil {
		return 0, false
	}
	return parseRetention(p.Value)
}

// auditRetentionDays 审计记录的保留天数。会话记录删除后录像无从查找，所以不短于录像的保留时长
func auditRetentionDays() (int, bool) {
	audit, limited := retentionDays(PropAuditSavedLimit)
	if !limited {
		return 0, false
	}
	recording, limited := retentionDays(PropRecordingSavedLimit)
	if !limited {
		return 0, false
	}
	return max(audit, recording), true
}

// auditRetentionDefaults 新增配置项的初始值。
// 1.4 及更早只有录像保留时长，命令记录随录像一起删除：升级后取它和 360 天中较长的一个，原来永久的继续永久；
// 禁止手动删除只在全新安装时默认打开，不改变已有系统的用法
func auditRetentionDefaults(properties map[string]string) map[string]string {
	saved, locked := strconv.Itoa(defaultAuditSavedDays), "true"
	if len(properties) > 0 {
		locked = "false"
		if old, ok := properties[PropRecordingSavedLimit]; ok {
			if days, limited := parseRetention(old); !limited {
				saved = "-"
			} else {
				saved = strconv.Itoa(max(days, defaultAuditSavedDays))
			}
		}
	}
	return map[string]string{PropAuditSavedLimit: saved, PropAuditDeleteLocked: locked}
}

// AuditDeleteLocked 是否禁止手动删除审计记录。读取失败时按禁止处理
func AuditDeleteLocked() bool {
	p, err := repository.PropertyRepository.FindByName(context.TODO(), PropAuditDeleteLocked)
	if err != nil {
		return !errors.Is(err, gorm.ErrRecordNotFound)
	}
	return p.Value == "true"
}

// CleanExpiredRecordings 删除超过保留时长的录像（含对象存储中的），保留会话和命令记录
func (service sessionService) CleanExpiredRecordings() {
	days, limited := retentionDays(PropRecordingSavedLimit)
	if !limited {
		return
	}
	ids, err := repository.SessionRepository.FindExpiredRecordingIds(orgctx.Background(), days)
	if err != nil {
		log.Error("查询过期录像失败", log.NamedError("err", err))
		return
	}
	for _, id := range ids {
		if err := service.removeRecording(id); err != nil {
			log.Error("删除过期录像失败", log.String("会话ID", id), log.NamedError("err", err))
		}
	}
}

func (service sessionService) removeRecording(id string) error {
	// 会话 ID 会拼进录像目录后 RemoveAll，见 DeleteByIds
	if _, err := uuid.Parse(id); err != nil {
		return errors.New("会话 ID 不合法")
	}
	if err := os.RemoveAll(path.Join(config.GlobalCfg.Guacd.Recording, id)); err != nil {
		return err
	}
	if err := repository.SessionRepository.MarkRecordingExpired(orgctx.Background(), id); err != nil {
		return err
	}
	RecordingStorageService.OnSessionDeleted(id)
	return nil
}

// CleanExpiredSessions 删除超过保留时长的会话及其命令记录、SQL 日志
func (service sessionService) CleanExpiredSessions() {
	days, limited := auditRetentionDays()
	if !limited {
		return
	}
	sessions, err := repository.SessionRepository.FindOutTimeSessions(orgctx.Background(), days)
	if err != nil {
		log.Error("查询过期会话失败", log.NamedError("err", err))
		return
	}
	ids := make([]string, 0, len(sessions))
	for i := range sessions {
		ids = append(ids, sessions[i].ID)
	}
	if err := service.DeleteByIds(orgctx.Background(), ids); err != nil {
		log.Error("删除过期会话失败", log.NamedError("err", err))
	}
}
