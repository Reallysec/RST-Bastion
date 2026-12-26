// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"next-terminal/server/global/cron"
	"next-terminal/server/model"
)

// JobType 企业版登记的计划任务类型
type JobType struct {
	// New 由任务记录构造可执行的任务
	New func(j *model.Job) cron.Job
	// Require 新建、修改、手动执行前的授权检查
	Require func() error
}

var jobTypes = map[string]JobType{}

// RegisterJobType 登记计划任务类型（Job.Func），只能在 init 阶段调用
func RegisterJobType(name string, t JobType) { jobTypes[name] = t }
