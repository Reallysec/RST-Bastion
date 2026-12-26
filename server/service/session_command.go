// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"sync"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/common/term"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

var SessionCommandService = new(sessionCommandService)

type sessionCommandService struct {
	baseService
}

// reviewTag 复核通过、告警放行的命令：记录器识别出这条命令时在命令记录上标出结果
type reviewTag struct {
	cmd    string
	review string
	at     time.Time
}

// reviewTags 会话 ID -> 待标记的命令
var reviewTags sync.Map

// TagCommand 标记会话中即将执行的命令（复核通过、告警放行）。30 秒内识别出的同一条命令带上该结果
func (s sessionCommandService) TagCommand(sessionId, cmd, review string) {
	v, _ := reviewTags.LoadOrStore(sessionId, &sync.Map{})
	v.(*sync.Map).Store(normalizeCommand(cmd), reviewTag{cmd: normalizeCommand(cmd), review: review, at: time.Now()})
}

// takeTag 取出与识别出的命令完全一致的标记（只用一次），顺带清理过期的标记。
// 不按包含关系匹配：否则复核通过的 ls 会把之后执行的 ls -la /root 也标成“复核通过”
func takeTag(sessionId, cmd string) string {
	v, ok := reviewTags.Load(sessionId)
	if !ok {
		return ""
	}
	m := v.(*sync.Map)
	cmd = normalizeCommand(cmd)
	found := ""
	m.Range(func(k, val any) bool {
		t := val.(reviewTag)
		if time.Since(t.at) > 30*time.Second {
			m.Delete(k)
			return true
		}
		if found == "" && cmd != "" && t.cmd == cmd {
			found = t.review
			m.Delete(k)
		}
		return true
	})
	return found
}

// NewRecorder 创建会话的命令记录器，识别出的命令异步写入数据库，不阻塞终端输出。
// 命令记在提交它的用户名下（recorder.InputBy 传入；共享会话里可能是加入者），未指明时记在 userId（会话所有者）名下
func (s sessionCommandService) NewRecorder(sessionId, userId, assetId string, cols int) *term.CommandRecorder {
	orgId := sessionOrgId(sessionId)
	return term.NewCommandRecorderBy(cols, func(user, cmd string) {
		if user == "" {
			user = userId
		}
		item := &model.SessionCommand{
			ID:        utils.UUID(),
			OrgId:     orgId,
			SessionId: sessionId,
			UserId:    user,
			AssetId:   assetId,
			Command:   cmd,
			Review:    takeTag(sessionId, cmd),
			Created:   common.NowJsonTime(),
		}
		go func() {
			if err := repository.SessionCommandRepository.Create(orgctx.Background(), item); err != nil {
				log.Error("保存命令记录失败", log.String("会话ID", sessionId), log.NamedError("err", err))
			}
		}()
	})
}

// RecordBlocked 记录被命令过滤拦截的命令
func (s sessionCommandService) RecordBlocked(sessionId, userId, assetId, cmd string) {
	s.RecordReview(sessionId, userId, assetId, cmd, "")
}

// RecordReview 记录未执行的命令：被拒绝（review 为空），或复核被驳回、超时、取消（review 为结果）
func (s sessionCommandService) RecordReview(sessionId, userId, assetId, cmd, review string) {
	item := &model.SessionCommand{
		ID:        utils.UUID(),
		OrgId:     sessionOrgId(sessionId),
		SessionId: sessionId,
		UserId:    userId,
		AssetId:   assetId,
		Command:   cmd,
		Blocked:   true,
		Review:    review,
		Created:   common.NowJsonTime(),
	}
	go func() {
		if err := repository.SessionCommandRepository.Create(orgctx.Background(), item); err != nil {
			log.Error("保存命令记录失败", log.String("会话ID", sessionId), log.NamedError("err", err))
		}
	}()
}

// ForgetSession 会话结束时清除未用到的标记
func (s sessionCommandService) ForgetSession(sessionId string) {
	reviewTags.Delete(sessionId)
}

// sessionOrgId 会话所属组织：命令记录与会话记在同一组织（docs/MULTI_ORG.md）
func sessionOrgId(sessionId string) string {
	if s, err := repository.SessionRepository.FindById(orgctx.Background(), sessionId); err == nil {
		return s.OrgId
	}
	return ""
}
