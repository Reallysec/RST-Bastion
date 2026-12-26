// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/global/cron"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

var JobService = new(jobService)

type jobService struct {
}

func (r jobService) ChangeStatusById(ctx context.Context, id, status string) error {
	job, err := repository.JobRepository.FindById(ctx, id)
	if err != nil {
		return err
	}
	if status == nt.JobStatusRunning {
		j, err := getJob(&job)
		if err != nil {
			return err
		}
		entryID, err := cron.GlobalCron.AddJob(job.Cron, j)
		if err != nil {
			return err
		}
		log.Debug("开启计划任务", log.String("任务名称", job.Name), log.Int("运行中计划任务数量", len(cron.GlobalCron.Entries())))

		jobForUpdate := model.Job{ID: id, Status: nt.JobStatusRunning, CronJobId: int(entryID)}

		return repository.JobRepository.UpdateById(ctx, &jobForUpdate)
	} else {
		cron.GlobalCron.Remove(cron.JobId(job.CronJobId))
		log.Debug("关闭计划任务", log.String("任务名称", job.Name), log.Int("运行中计划任务数量", len(cron.GlobalCron.Entries())))
		jobForUpdate := model.Job{ID: id, Status: nt.JobStatusNotRunning}
		return repository.JobRepository.UpdateById(ctx, &jobForUpdate)
	}
}

// errUnknownJob 本版本没有这种任务：类型写错，或任务由企业版创建、当前运行的是社区版
var errUnknownJob = errors.New("未识别的任务")

func getJob(j *model.Job) (job cron.Job, err error) {
	switch j.Func {
	case nt.FuncCheckAssetStatusJob:
		job = CheckAssetStatusJob{
			ID:          j.ID,
			OrgId:       j.OrgId,
			Mode:        j.Mode,
			ResourceIds: j.ResourceIds,
			Metadata:    j.Metadata,
		}
	case nt.FuncShellJob:
		job = ShellJob{
			ID:          j.ID,
			OrgId:       j.OrgId,
			Mode:        j.Mode,
			ResourceIds: j.ResourceIds,
			Metadata:    j.Metadata,
		}
	default:
		t, ok := jobTypes[j.Func]
		if !ok {
			return nil, errUnknownJob
		}
		job = t.New(j)
	}
	return job, err
}

// RequireLicense 检查每种任务类型的授权，本版本没有的类型返回错误（空串跳过）。
// Shell 脚本与资产状态检测不需要授权
func (r jobService) RequireLicense(funcs ...string) error {
	for _, f := range funcs {
		var err error
		switch {
		case f == "" || f == nt.FuncCheckAssetStatusJob || f == nt.FuncShellJob:
		default:
			if t, ok := jobTypes[f]; ok {
				err = t.Require()
			} else {
				err = errUnknownJob
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (r jobService) ExecJobById(ctx context.Context, id string) (err error) {
	job, err := repository.JobRepository.FindById(ctx, id)
	if err != nil {
		return err
	}
	if err := r.RequireLicense(job.Func); err != nil {
		return err
	}
	j, err := getJob(&job)
	if err != nil {
		return err
	}
	j.Run()
	return nil
}

func (r jobService) InitJob() error {
	jobs, _ := repository.JobRepository.FindAll(orgctx.Background())
	if len(jobs) == 0 {
		return r.CreateBuiltin(orgctx.DefaultOrgID)
	} else {
		for i := range jobs {
			if jobs[i].Status == nt.JobStatusRunning {
				err := r.ChangeStatusById(jobCtx(jobs[i].OrgId), jobs[i].ID, nt.JobStatusRunning)
				if errors.Is(err, errUnknownJob) {
					// 保留启用状态，换回支持它的版本后自动恢复。清掉上次运行留下的调度编号，避免停用它时误删别的任务
					log.Warn("当前版本不支持该计划任务，已跳过", log.String("任务名称", jobs[i].Name), log.String("类型", jobs[i].Func))
					err = repository.JobRepository.UpdateById(jobCtx(jobs[i].OrgId), &model.Job{ID: jobs[i].ID, CronJobId: -1})
				}
				if err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (r jobService) Create(ctx context.Context, o *model.Job) (err error) {
	if err := r.RequireLicense(o.Func); err != nil {
		return err
	}

	if o.Status == nt.JobStatusRunning {
		j, err := getJob(o)
		if err != nil {
			return err
		}
		jobId, err := cron.GlobalCron.AddJob(o.Cron, j)
		if err != nil {
			return err
		}
		o.CronJobId = int(jobId)
	}

	return repository.JobRepository.Create(ctx, o)
}

func (r jobService) DeleteJobById(ctx context.Context, id string) error {
	job, err := repository.JobRepository.FindById(ctx, id)
	if err != nil {
		return err
	}
	if job.Status == nt.JobStatusRunning {
		if err := r.ChangeStatusById(ctx, id, nt.JobStatusNotRunning); err != nil {
			return err
		}
	}
	return repository.JobRepository.DeleteJobById(ctx, id)
}

func (r jobService) UpdateById(ctx context.Context, m *model.Job) error {
	job, err := repository.JobRepository.FindById(ctx, m.ID)
	if err != nil {
		return err
	}
	if err := r.RequireLicense(job.Func, m.Func); err != nil {
		return err
	}
	if err := repository.JobRepository.UpdateById(ctx, m); err != nil {
		return err
	}

	if job.Status == nt.JobStatusRunning {
		if err := r.ChangeStatusById(ctx, m.ID, nt.JobStatusNotRunning); err != nil {
			return err
		}
		if err := r.ChangeStatusById(ctx, m.ID, nt.JobStatusRunning); err != nil {
			return err
		}
	}

	return nil
}

// jobCtx 计划任务在所属组织内执行（docs/MULTI_ORG.md）
func jobCtx(orgId string) context.Context {
	return orgctx.WithOrg(context.Background(), orgId)
}

// CreateBuiltin 为组织创建内置的「资产状态检测」任务（新建组织时调用）
func (r jobService) CreateBuiltin(orgId string) error {
	job := model.Job{
		ID:      utils.UUID(),
		OrgId:   orgId,
		Name:    "资产状态检测",
		Func:    nt.FuncCheckAssetStatusJob,
		Cron:    "0 0/10 * * * ?",
		Mode:    nt.JobModeAll,
		Status:  nt.JobStatusRunning,
		Created: common.NowJsonTime(),
		Updated: common.NowJsonTime(),
	}
	return r.Create(jobCtx(orgId), &job)
}
