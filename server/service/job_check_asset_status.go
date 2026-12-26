// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/i18n"
	"strings"
	"sync"
	"time"

	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

type CheckAssetStatusJob struct {
	ID          string
	OrgId       string // 任务所属组织：定时执行时在该组织内查找资产、写日志
	Mode        string
	ResourceIds string
	Metadata    string
}

// checkAssetConcurrency 同时检测的资产数上限。原实现每个资产一个 goroutine 同时拨号，
// 资产多时瞬间占满文件描述符
const checkAssetConcurrency = 50

// runningCheckJobs 正在执行的检测任务：上一轮还没跑完时跳过本轮，避免叠加
var runningCheckJobs sync.Map

func (r CheckAssetStatusJob) Run() {
	if r.ID == "" {
		return
	}
	if _, running := runningCheckJobs.LoadOrStore(r.ID, struct{}{}); running {
		log.Warn("上一轮资产状态检测尚未结束，跳过本轮", log.String("jobId", r.ID))
		return
	}
	defer runningCheckJobs.Delete(r.ID)

	var assets []model.Asset
	if r.Mode == nt.JobModeAll {
		assets, _ = repository.AssetRepository.FindAll(jobCtx(r.OrgId))
	} else {
		assets, _ = repository.AssetRepository.FindByIds(jobCtx(r.OrgId), strings.Split(r.ResourceIds, ","))
	}

	if len(assets) == 0 {
		return
	}

	msgChan := make(chan string, len(assets))
	sem := make(chan struct{}, checkAssetConcurrency)
	for i := range assets {
		asset := assets[i]
		go func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			t1 := time.Now()
			var (
				msg  string
				ip   = asset.IP
				port = asset.Port
			)

			active, err := AssetService.CheckStatus(&asset, ip, port)

			elapsed := time.Since(t1)
			if err == nil {
				msg = i18n.Tf("资产「%v」存活状态检测完成，存活「%v」，耗时「%v」", asset.Name, active, elapsed)
			} else {
				msg = i18n.Tf("资产「%v」存活状态检测完成，存活「%v」，耗时「%v」，原因： %v", asset.Name, active, elapsed, err.Error())
			}

			var message = ""
			if !active && err != nil {
				message = err.Error()
			}
			_ = repository.AssetRepository.UpdateActiveById(jobCtx(r.OrgId), active, message, asset.ID)
			log.Debug(msg)
			msgChan <- msg
		}()
	}

	var message = ""
	for i := 0; i < len(assets); i++ {
		message += <-msgChan + "\n"
	}

	_ = repository.JobRepository.UpdateLastUpdatedById(jobCtx(r.OrgId), r.ID)
	jobLog := model.JobLog{
		ID:        utils.UUID(),
		JobId:     r.ID,
		Timestamp: common.NowJsonTime(),
		Message:   message,
	}

	_ = repository.JobLogRepository.Create(jobCtx(r.OrgId), &jobLog)
}
