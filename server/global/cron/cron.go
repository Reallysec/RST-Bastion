// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package cron

import "github.com/robfig/cron/v3"

var GlobalCron *cron.Cron

type Job cron.Job

func init() {
	GlobalCron = cron.New(cron.WithSeconds())
	GlobalCron.Start()
}

func JobId(jobId int) cron.EntryID {
	return cron.EntryID(jobId)
}
