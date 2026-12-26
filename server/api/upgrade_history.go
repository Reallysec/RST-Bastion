// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"next-terminal/server/branding"
	"next-terminal/server/common"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/release"
	"next-terminal/server/repository"
	"next-terminal/server/upgrade"
)

// 更新记录与更新后的提示。一次更新是 upgrade_logs 里的一条 result：一键升级由 auditUpgradeResult 补记，
// 手动升级（命令行）没有任务状态，由 trackRelease 在启动时比较版本得出。

const (
	upgradeHistoryLimit = 3
	sourceCLI           = "cli"
)

// upgradeRecord 一次更新，失败和回滚的也算
type upgradeRecord struct {
	ID       string          `json:"id"`
	From     string          `json:"from"`
	To       string          `json:"to"`
	Result   string          `json:"result"` // 见 upgrade.State*
	Source   string          `json:"source"` // online / offline / cli
	Username string          `json:"username"`
	Reason   string          `json:"reason,omitempty"` // 没有成功时的原因
	Created  common.JsonTime `json:"created"`
	Notes    []release.Note  `json:"notes"`
}

// versionChange 还没有人确认的更新
type versionChange struct {
	From  string         `json:"from"`
	To    string         `json:"to"`
	Notes []release.Note `json:"notes"`
}

func encodeNotes(notes []release.Note) string {
	if len(notes) == 0 {
		return ""
	}
	b, _ := json.Marshal(notes)
	return string(b)
}

func upgradeHistory(ctx context.Context) ([]upgradeRecord, error) {
	logs, err := repository.UpgradeLogRepository.Recent(ctx, upgradeHistoryLimit, "result")
	if err != nil {
		return nil, err
	}
	out := make([]upgradeRecord, 0, len(logs))
	for _, l := range logs {
		r := upgradeRecord{
			ID: l.ID, From: l.FromVersion, To: l.ToVersion, Result: l.Result, Source: l.Source, Username: l.Username, Created: l.Created,
			Notes: release.NotesBetween(l.FromVersion, l.ToVersion, release.ParseNotes([]byte(l.Notes)), release.EmbeddedNotes()),
		}
		if l.Result != upgrade.StateSucceeded {
			// 任务编号和备份文件名里没有全角冒号，第一个之后就是原因（见 auditUpgradeResult）
			_, r.Reason, _ = strings.Cut(l.Detail, "：")
		}
		out = append(out, r)
	}
	return out, nil
}

// recentVersions 当前及之前共三个版本的说明，新的在前
func recentVersions() []release.Note {
	notes := release.NotesBetween("0.0.0-0", branding.Release, release.EmbeddedNotes())
	return notes[:min(len(notes), upgradeHistoryLimit)]
}

// pendingUpdate 还没有人确认的更新，没有时为 nil。连续更新了几次都没确认时合并成一次
func pendingUpdate(ctx context.Context) (*versionChange, error) {
	rows, err := repository.UpgradeLogRepository.PendingVersions(ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	from, to := rows[0].FromVersion, branding.Release
	// 之后又手动换回了旧版本时不提示
	if rows[len(rows)-1].ToVersion != to || !release.Newer(to, from) {
		return nil, nil
	}
	return &versionChange{From: from, To: to, Notes: release.NotesBetween(from, to, release.EmbeddedNotes())}, nil
}

// trackRelease 启动时与上次运行的版本比较，记下版本变化。全新安装只记下当前版本，不提示
func trackRelease(ctx context.Context) {
	cur := branding.Release
	if !release.IsRelease(cur) {
		return
	}
	last, err := repository.UpgradeLogRepository.Recent(ctx, 1, "version")
	if err != nil {
		log.Warn("读取上次运行的版本失败", log.NamedError("err", err))
		return
	}
	var from string
	var since time.Time
	if len(last) > 0 {
		from, since = last[0].ToVersion, last[0].Created.Time
	}
	if from == cur {
		return
	}
	job := jobTo(cur)
	if job != nil && !job.StartedAt.Before(since) && (from == "" || from == job.From) {
		// 一键升级到当前版本，结果由 auditUpgradeResult 记录。from 为空：从还没有这项记录的旧版本升上来
		from = job.From
	} else {
		job = nil
	}
	row := model.UpgradeLog{Action: "version", FromVersion: from, ToVersion: cur, Result: "ok"}
	if from != "" && release.Newer(cur, from) {
		row.Result = "pending"
		if job == nil {
			saveUpgradeLog(ctx, model.UpgradeLog{Action: "result", Source: sourceCLI, FromVersion: from, ToVersion: cur, Result: upgrade.StateSucceeded})
		}
	}
	saveUpgradeLog(ctx, row)
}

// jobTo 最近一次一键升级的任务，目标不是 version 或没有切换到它时返回 nil
func jobTo(version string) *upgrade.Job {
	d := upgradeDir()
	if d == "" {
		return nil
	}
	st, err := d.ReadStatus()
	if err != nil || st == nil || st.Job == nil || st.Job.To != version || !release.IsRelease(st.Job.From) {
		return nil
	}
	switch st.Job.State {
	case upgrade.StateRunning, upgrade.StateSucceeded, upgrade.StateInterrupted:
		return st.Job
	}
	return nil
}
