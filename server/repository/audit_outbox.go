// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"next-terminal/server/common"
	"next-terminal/server/log"
	"next-terminal/server/model"
)

// 外发的审计记录类别
const (
	AuditLogin     = "login"     // 登录成功、失败
	AuditOperation = "operation" // 操作日志
	AuditSession   = "session"   // 会话开始、结束
	AuditCommand   = "command"   // 命令记录
	AuditSQL       = "sql"       // SQL 日志
	AuditFile      = "file"      // 文件传输
	AuditPassword  = "password"  // 改密日志
)

// AuditKinds 全部类别
var AuditKinds = []string{AuditLogin, AuditOperation, AuditSession, AuditCommand, AuditSQL, AuditFile, AuditPassword}

// auditFieldMax 单个字段的最大字节数：日志服务器大多只接收 8 KB 以内的消息，完整内容在本系统里查看
const auditFieldMax = 4000

var AuditOutboxRepository = new(auditOutboxRepository)

type auditOutboxRepository struct {
	baseRepository
	kinds atomic.Pointer[map[string]bool]
}

// SetKinds 设置要外发的类别；空表示不外发，之后的日志不再写入待发表
func (r *auditOutboxRepository) SetKinds(kinds []string) {
	m := map[string]bool{}
	for _, k := range kinds {
		m[k] = true
	}
	r.kinds.Store(&m)
}

// Add 写入一条待发记录。使用与原日志相同的 c，原日志在事务里时两者一起提交或回滚。
// 失败只记日志：外发不能影响审计记录本身
func (r *auditOutboxRepository) Add(c context.Context, kind, id string, at common.JsonTime, fields map[string]interface{}) {
	kinds := r.kinds.Load()
	if kinds == nil || !(*kinds)[kind] {
		return
	}
	for k, v := range fields {
		if s, ok := v.(string); ok && len(s) > auditFieldMax {
			cut := auditFieldMax
			for cut > 0 && !utf8.RuneStart(s[cut]) {
				cut--
			}
			fields[k] = strings.ToValidUTF8(s[:cut], "")
			fields["truncated"] = true
		}
	}
	fields["id"], fields["kind"], fields["time"] = id, kind, at.Format(time.RFC3339Nano)
	body, err := json.Marshal(fields)
	if err == nil {
		err = r.GetDB(c).Create(&model.AuditOutbox{Kind: kind, Payload: string(body), Created: common.NowJsonTime()}).Error
	}
	if err != nil {
		log.Error("写入待外发日志失败", log.String("类别", kind), log.NamedError("err", err))
	}
}

// Next 最早的 limit 条
func (r *auditOutboxRepository) Next(c context.Context, limit int) (o []model.AuditOutbox, err error) {
	err = r.GetDB(c).Order("id").Limit(limit).Find(&o).Error
	return
}

func (r *auditOutboxRepository) DeleteByIds(c context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	return r.GetDB(c).Where("id in ?", ids).Delete(&model.AuditOutbox{}).Error
}

func (r *auditOutboxRepository) Count(c context.Context) (n int64, err error) {
	err = r.GetDB(c).Model(&model.AuditOutbox{}).Count(&n).Error
	return
}

// Trim 只保留最新的 keep 条，返回丢弃的数量
func (r *auditOutboxRepository) Trim(c context.Context, keep int) (int64, error) {
	var ids []int64
	if err := r.GetDB(c).Model(&model.AuditOutbox{}).Order("id desc").Offset(keep).Limit(1).Pluck("id", &ids).Error; err != nil || len(ids) == 0 {
		return 0, err
	}
	res := r.GetDB(c).Where("id <= ?", ids[0]).Delete(&model.AuditOutbox{})
	return res.RowsAffected, res.Error
}

// addSession 会话开始（start）、结束（end）
func (r *auditOutboxRepository) addSession(c context.Context, event string, s model.Session) {
	fields := map[string]interface{}{"event": event, "orgId": s.OrgId, "sessionId": s.ID, "userId": s.Creator, "assetId": s.AssetId,
		"account": s.Username, "protocol": s.Protocol, "mode": s.Mode, "assetIp": s.IP, "assetPort": s.Port, "clientIp": s.ClientIP}
	at := s.ConnectedTime
	if event == "end" {
		at = s.DisconnectedTime
		fields["code"], fields["message"] = s.Code, s.Message
		if !s.ConnectedTime.IsZero() {
			fields["durationSeconds"] = int64(s.DisconnectedTime.Sub(s.ConnectedTime.Time).Seconds())
		}
	}
	r.Add(c, AuditSession, s.ID+"-"+event, at, fields)
}

// AddSessionEnd 会话已断开；s 为断开后的会话
func (r *auditOutboxRepository) AddSessionEnd(c context.Context, s model.Session) {
	r.addSession(c, "end", s)
}
