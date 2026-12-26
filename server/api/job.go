// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"next-terminal/server/common"
	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"strconv"
	"strings"

	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/labstack/echo/v4"
)

type JobApi struct{}

func (api JobApi) JobCreateEndpoint(c echo.Context) error {
	var item model.Job
	if err := c.Bind(&item); err != nil {
		return err
	}

	if msg := shellJobDenied(c, item); msg != "" {
		return Fail(c, -1, msg)
	}
	item.ID = utils.UUID()
	stampJob(c, &item)
	item.Created = common.NowJsonTime()

	if err := service.JobService.Create(Ctx(c), &item); err != nil {
		return err
	}
	return Success(c, "")
}

func (api JobApi) JobPagingEndpoint(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	name := c.QueryParam("name")
	status := c.QueryParam("status")

	order := c.QueryParam("order")
	field := c.QueryParam("field")

	items, total, err := repository.JobRepository.Find(Ctx(c), pageIndex, pageSize, name, status, order, field)
	if err != nil {
		return err
	}

	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}

func (api JobApi) JobUpdateEndpoint(c echo.Context) error {
	id := c.Param("id")

	var item model.Job
	if err := c.Bind(&item); err != nil {
		return err
	}
	item.ID = id
	if msg := shellJobDenied(c, item); msg != "" {
		return Fail(c, -1, msg)
	}
	if msg, err := existingShellJobDenied(c, id); err != nil {
		return err
	} else if msg != "" {
		return Fail(c, -1, msg)
	}
	stampJob(c, &item)
	if err := service.JobService.UpdateById(Ctx(c), &item); err != nil {
		return err
	}

	return Success(c, nil)
}

func (api JobApi) JobChangeStatusEndpoint(c echo.Context) error {
	id := c.Param("id")
	status := c.QueryParam("status")
	if status == nt.JobStatusRunning {
		if msg, err := existingShellJobDenied(c, id); err != nil {
			return err
		} else if msg != "" {
			return Fail(c, -1, msg)
		}
	}
	// 开启时检查授权；关闭总是允许。启动时恢复调度走 InitJob，不经过这里
	if status == nt.JobStatusRunning {
		job, err := repository.JobRepository.FindById(Ctx(c), id)
		if err != nil {
			return err
		}
		if err := service.JobService.RequireLicense(job.Func); err != nil {
			return err
		}
	}
	if err := service.JobService.ChangeStatusById(Ctx(c), id, status); err != nil {
		return err
	}
	return Success(c, "")
}

func (api JobApi) JobExecEndpoint(c echo.Context) error {
	id := c.Param("id")
	if msg, err := existingShellJobDenied(c, id); err != nil {
		return err
	} else if msg != "" {
		return Fail(c, -1, msg)
	}
	if err := service.JobService.ExecJobById(Ctx(c), id); err != nil {
		return err
	}
	return Success(c, "")
}

func (api JobApi) JobDeleteEndpoint(c echo.Context) error {
	ids := c.Param("id")

	split := strings.Split(ids, ",")
	for i := range split {
		jobId := split[i]
		if err := service.JobService.DeleteJobById(Ctx(c), jobId); err != nil {
			return err
		}
	}

	return Success(c, nil)
}

func (api JobApi) JobGetEndpoint(c echo.Context) error {
	id := c.Param("id")

	item, err := repository.JobRepository.FindById(Ctx(c), id)
	if err != nil {
		return err
	}

	return Success(c, item)
}

func (api JobApi) JobGetLogsEndpoint(c echo.Context) error {
	id := c.Param("id")
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	// 执行日志是子表（没有 org_id）：先在当前组织内确认计划任务存在
	if _, err := repository.JobRepository.FindById(Ctx(c), id); err != nil {
		return notFoundOr(c, err, "计划任务不存在")
	}
	items, total, err := repository.JobLogRepository.FindByJobId(Ctx(c), id, pageIndex, pageSize)
	if err != nil {
		return err
	}

	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}

func (api JobApi) JobDeleteLogsEndpoint(c echo.Context) error {
	id := c.Param("id")
	if _, err := repository.JobRepository.FindById(Ctx(c), id); err != nil {
		return notFoundOr(c, err, "计划任务不存在")
	}
	if err := repository.JobLogRepository.DeleteByJobId(Ctx(c), id); err != nil {
		return err
	}
	return Success(c, "")
}

// jobHook 企业版任务类型在接口层的处理，按 Job.Func 登记
type jobHook struct {
	// denied 当前账户能否创建、修改、启用、执行该任务，不能时返回原因
	denied func(c echo.Context, job model.Job) string
	// stamp 保存前由服务端改写任务字段，不需要时为 nil
	stamp func(c echo.Context, job *model.Job)
}

var jobHooks = map[string]jobHook{}

func stampJob(c echo.Context, job *model.Job) {
	if h := jobHooks[job.Func]; h.stamp != nil {
		h.stamp(c, job)
	}
}

// shellJobDenied 检查当前账户能否创建、修改、启用、执行该 Shell 任务，不能时返回原因。
// 本机模式在服务器（容器）内以服务进程身份执行命令，可读取配置与加密密钥，只允许超级管理员；
// 资产模式会用资产保存的凭证在资产上执行命令，需要能接入全部资产（超级管理员或拥有「资产管理-接入」权限）。
func shellJobDenied(c echo.Context, job model.Job) string {
	if h, ok := jobHooks[job.Func]; ok {
		return h.denied(c, job)
	}
	if job.Func != nt.FuncShellJob {
		return ""
	}
	account, _ := GetCurrentAccount(c)
	if account == nil {
		return "获取当前登录账户失败"
	}
	if service.UserService.IsSuperAdmin(account.ID) {
		return ""
	}
	if job.Mode == nt.JobModeSelf {
		return "在服务器本机执行的 Shell 任务只有超级管理员可以操作"
	}
	if !service.UserService.CanAccessAllAssets(Ctx(c), account) {
		return "Shell 任务会使用资产保存的凭证执行命令，需要「资产管理-接入」权限"
	}
	return ""
}

// existingShellJobDenied 同 shellJobDenied，针对已保存的任务
func existingShellJobDenied(c echo.Context, id string) (string, error) {
	job, err := repository.JobRepository.FindById(Ctx(c), id)
	if err != nil {
		return "", err
	}
	return shellJobDenied(c, job), nil
}
