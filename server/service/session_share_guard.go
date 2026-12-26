// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"slices"
	"sort"
	"sync"

	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/common/term"
	"next-terminal/server/global/session"
	"next-terminal/server/i18n"
	"next-terminal/server/model"
	"next-terminal/server/repository"
)

// 共享会话中加入者的输入：命令过滤、复核与复核通过后的检查。
//
// 有操作权的加入者实际上以所有者会话的登录账号操作，因此：
//   - 操作权要求加入者自己有允许该账号的授权（见 joinerGrant），授权失效时收回（RecheckControl）；
//   - 加入者的输入既要通过会话的命令过滤器（所有者授权上的），也要通过加入者自己那条授权上的命令过滤器，
//     取最严格的结果：拒绝 > 复核 > 告警 > 放行（见 EvaluateShared）；
//   - 加入者提交的命令复核通过后，执行前确认他仍在会话中且仍有操作权（见 ApprovedCommandBlocked）。

// sessionSharing 会话共享的收尾，由企业版登记。没有登记时会话里不会有加入者，也就没有要收尾的。
// 命令过滤不经过它：每次输入都要过滤，没有共享时也一样（见 ShareGuards、EvaluateShared）
var sessionSharing interface {
	EndBySession(sessionId string)
	KickUser(userId, reason string)
	RecheckControl(assetId string)
} = noSharing{}

type noSharing struct{}

func (noSharing) EndBySession(string)     {}
func (noSharing) KickUser(string, string) {}
func (noSharing) RecheckControl(string)   {}

// joinerGrant 用户以 username 账号接入资产的授权。可接入全部资产时 ok 为 true、grant 为 nil（不额外过滤）。
// 在会话（资产）所在组织 orgId 内判断，用户必须能在该组织内操作（docs/MULTI_ORG.md）
func joinerGrant(orgId, userId, assetId, username string) (ok bool, grant *model.Authorised) {
	if assetId == "" || !OrgService.CanActIn(orgId, userId) {
		return false, nil
	}
	ctx := orgctx.WithOrg(context.Background(), orgId)
	u, err := repository.UserRepository.FindById(ctx, userId)
	if err != nil || u.Status == nt.StatusDisabled {
		return false, nil
	}
	if UserService.CanAccessAllAssets(ctx, &u) {
		return true, nil
	}
	candidates, err := AuthorisedService.AuthorisedCandidates(ctx, userId, assetId)
	if err != nil {
		return false, nil
	}
	grant = PickAuthorised(candidates, username)
	return grant != nil, grant
}

// JoinerGuard 加入者自己授权上的命令过滤器；p 为 nil（所有者自己的输入）或没有过滤器时为 nil
func JoinerGuard(p *session.Participant) *CommandGuard {
	if p == nil {
		return nil
	}
	g, _ := p.Guard().(*CommandGuard)
	return g
}

// ShareGuards 一次输入要用到的过滤器：checks 决定结果（会话的过滤器、提交者自己的过滤器），
// observers 是其他有操作权的加入者的过滤器，只用来跟踪键入内容（当前行可能是多人一起输入的），结果不采用
func ShareGuards(live *session.Session, sessionGuard *CommandGuard, from *session.Participant) (checks, observers []*CommandGuard) {
	checks = []*CommandGuard{sessionGuard, JoinerGuard(from)}
	if live == nil {
		return checks, nil
	}
	for _, p := range live.Participants() {
		if p != from && p.Control() {
			if g := JoinerGuard(p); g != nil {
				observers = append(observers, g)
			}
		}
	}
	return checks, observers
}

// EvaluateShared 用多个过滤器检查一次输入，取最严格的结果：拒绝 > 复核 > 告警 > 放行。
// 都要求复核时取最先出现的回车；告警合并
func EvaluateShared(rec *term.CommandRecorder, input []byte, checks, observers []*CommandGuard) Verdict {
	var out Verdict
	seen := map[*CommandGuard]bool{}
	first := true
	for _, g := range checks {
		if g == nil || seen[g] {
			continue
		}
		seen[g] = true
		v := g.Evaluate(rec, input)
		if first {
			out, first = v, false
			continue
		}
		out = stricterVerdict(out, v)
	}
	for _, g := range observers {
		if g == nil || seen[g] {
			continue
		}
		seen[g] = true
		g.Evaluate(rec, input)
	}
	return out
}

func stricterVerdict(a, b Verdict) Verdict {
	switch {
	case a.Action == model.CommandRuleReject:
		return a
	case b.Action == model.CommandRuleReject:
		return b
	}
	alerts := a.Alerts
	for _, c := range b.Alerts {
		if !slices.Contains(alerts, c) {
			alerts = append(alerts, c)
		}
	}
	w := a
	switch {
	case a.Action == model.CommandRuleReview && b.Action == model.CommandRuleReview:
		if b.Hold < a.Hold {
			w = b
		}
	case b.Action == model.CommandRuleReview:
		w = b
	}
	w.Alerts = alerts
	return w
}

// SettleShared 复核前等回显追上（见 CommandGuard.SettleReview），并让每个过滤器都检查将要执行的那一行：任一拒绝即拒绝
func SettleShared(ctx context.Context, rec *term.CommandRecorder, v Verdict, checks []*CommandGuard) Verdict {
	settled := false
	for _, g := range checks {
		if g == nil {
			continue
		}
		if !settled {
			v, settled = g.SettleReview(ctx, rec, v), true
		} else if a, _ := g.Decide(v.Command); a == model.CommandRuleReject {
			v.Action = model.CommandRuleReject
		}
		if v.Action == model.CommandRuleReject {
			return v
		}
	}
	return v
}

// ApprovedCommandBlocked 命令复核通过后、执行之前的检查，返回不能执行的原因（为空表示可以执行）。
// 审批可能持续几分钟：等待是否已被取消（用户撤回、会话结束），「命令复核」授权、会话的资产授权是否仍然有效；
// 命令由加入者 from 提交时，还要求他仍在会话中、仍有操作权、自己的授权仍然有效
func ApprovedCommandBlocked(ctx context.Context, sessionId string, from *session.Participant) string {
	switch {
	case ctx.Err() != nil:
		return "等待期间已取消或会话已结束"
	case !CommandReviewAvailable():
		return "「命令复核」授权已失效"
	case !SessionService.StillAuthorised(sessionId):
		return "资产授权已失效"
	}
	if from == nil {
		return ""
	}
	live := session.GlobalSessionManager.GetById(sessionId)
	if live == nil || live.GetParticipant(from.ID) != from || !from.Control() {
		return "提交命令的加入者已失去操作权"
	}
	s, err := repository.SessionRepository.FindById(orgctx.Background(), sessionId)
	if err != nil {
		return "资产授权已失效"
	}
	if ok, _ := joinerGrant(s.OrgId, from.UserId, s.AssetId, s.Username); !ok {
		return "提交命令的加入者的资产授权已失效"
	}
	return ""
}

// CommandNotExecutedNotice 复核已通过、但执行前的检查未通过时显示在终端里的提示
func CommandNotExecutedNotice(reason string) string {
	return "\x1b[1;31m" + i18n.T("复核已通过，但"+reason+"，命令未执行") + "\x1b[0m\r\n"
}

// LineTypists 当前行由哪些用户输入（按输入的字符数从多到少）。共享会话中命令复核的工单记下这些用户，
// 他们不能审批这条命令：否则加入者键入命令、由有审批权的所有者按回车（或反过来）就能自己审批自己
type LineTypists struct {
	mu     sync.Mutex
	counts map[string]int
}

// Note 记下 userId 的一段输入。回车、Ctrl+C、Ctrl+U、Ctrl+O 结束或清空当前行
func (l *LineTypists) Note(userId string, p []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range p {
		switch {
		case c == '\r' || c == '\n' || c == 0x03 || c == 0x15 || c == 0x0f:
			l.counts = nil
		case c >= 0x20 && c != 0x7f:
			if l.counts == nil {
				l.counts = map[string]int{}
			}
			l.counts[userId]++
		}
	}
}

// Users 当前行的输入者
func (l *LineTypists) Users() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, 0, len(l.counts))
	for u := range l.counts {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool {
		if l.counts[out[i]] != l.counts[out[j]] {
			return l.counts[out[i]] > l.counts[out[j]]
		}
		return out[i] < out[j]
	})
	return out
}

// Reset 当前行已提交或作废
func (l *LineTypists) Reset() {
	l.mu.Lock()
	l.counts = nil
	l.mu.Unlock()
}
