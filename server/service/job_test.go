// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"errors"
	"testing"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/global/cron"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

type noopJob struct{}

func (noopJob) Run() {}

// 本版本不支持的任务类型（如企业版创建的任务留在社区版的库里）：启动时跳过并保留启用状态，不能新建
func TestUnknownJobType(t *testing.T) {
	const name = "test-unsupported-job"
	j := &model.Job{ID: utils.UUID(), Name: name, Func: name, Cron: "0 0 0 1 1 *", Mode: nt.JobModeAll,
		Status: nt.JobStatusRunning, CronJobId: 1, Created: common.NowJsonTime(), Updated: common.NowJsonTime()}
	if err := JobService.Create(tctx, &model.Job{ID: utils.UUID(), Name: name, Func: name}); !errors.Is(err, errUnknownJob) {
		t.Fatalf("create = %v", err)
	}
	if err := repository.JobRepository.Create(tctx, j); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = JobService.DeleteJobById(tctx, j.ID) })
	if err := JobService.InitJob(); err != nil {
		t.Fatalf("startup must not fail: %v", err)
	}
	got, err := repository.JobRepository.FindById(tctx, j.ID)
	if err != nil || got.Status != nt.JobStatusRunning || got.CronJobId != -1 {
		t.Fatalf("skipped job = %+v %v", got, err)
	}

	// 登记之后恢复调度
	RegisterJobType(name, JobType{New: func(*model.Job) cron.Job { return noopJob{} }, Require: func() error { return nil }})
	t.Cleanup(func() { delete(jobTypes, name) })
	if err := JobService.ChangeStatusById(tctx, j.ID, nt.JobStatusRunning); err != nil {
		t.Fatal(err)
	}
	if got, _ = repository.JobRepository.FindById(tctx, j.ID); got.CronJobId < 1 {
		t.Fatalf("job not scheduled: %+v", got)
	}
}

// 修改任务时新旧两种类型的授权都要检查
func TestRequireLicenseChecksEveryType(t *testing.T) {
	denied := errors.New("denied")
	RegisterJobType("test-free", JobType{Require: func() error { return nil }})
	RegisterJobType("test-paid", JobType{Require: func() error { return denied }})
	t.Cleanup(func() { delete(jobTypes, "test-free"); delete(jobTypes, "test-paid") })
	if err := JobService.RequireLicense("test-free", "test-paid"); !errors.Is(err, denied) {
		t.Fatalf("second type not checked: %v", err)
	}
	if err := JobService.RequireLicense("test-free", nt.FuncCheckAssetStatusJob, ""); err != nil {
		t.Fatal(err)
	}
}
