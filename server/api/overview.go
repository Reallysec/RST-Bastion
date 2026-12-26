// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"next-terminal/server/common/nt"
	"next-terminal/server/dto"
	"next-terminal/server/global/stat"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"time"

	"github.com/labstack/echo/v4"
)

type OverviewApi struct{}

func (api OverviewApi) OverviewCounterEndPoint(c echo.Context) error {
	var (
		totalUser           int64
		onlineUser          int64
		countOfflineSession int64
		totalAsset          int64
		activeAsset         int64
		failLoginCount      int64
	)
	totalUser, _ = repository.UserRepository.Count(Ctx(c))
	onlineUser, _ = repository.UserRepository.CountOnlineUser(Ctx(c))
	countOfflineSession, _ = repository.SessionRepository.CountOfflineSession(Ctx(c))
	totalAsset, _ = repository.AssetRepository.Count(Ctx(c))
	activeAsset, _ = repository.AssetRepository.CountByActive(Ctx(c), true)
	// 登录日志是全局的（docs/MULTI_ORG.md 5）：只有系统级用户能看登录统计
	if overviewSystemUser(c) {
		failLoginCount, _ = repository.LoginLogRepository.CountByState(Ctx(c), "0")
	}

	counter := dto.Counter{
		TotalUser:      totalUser,
		OnlineUser:     onlineUser,
		OfflineSession: countOfflineSession,
		TotalAsset:     totalAsset,
		ActiveAsset:    activeAsset,
		FailLoginCount: failLoginCount,
	}

	return Success(c, counter)
}

func (api OverviewApi) OverviewAssetEndPoint(c echo.Context) error {
	var (
		ssh        int64
		rdp        int64
		vnc        int64
		telnet     int64
		kubernetes int64
	)

	ssh, _ = repository.AssetRepository.CountByProtocol(Ctx(c), nt.SSH)
	rdp, _ = repository.AssetRepository.CountByProtocol(Ctx(c), nt.RDP)
	vnc, _ = repository.AssetRepository.CountByProtocol(Ctx(c), nt.VNC)
	telnet, _ = repository.AssetRepository.CountByProtocol(Ctx(c), nt.Telnet)
	kubernetes, _ = repository.AssetRepository.CountByProtocol(Ctx(c), nt.K8s)

	m := echo.Map{
		"ssh":        ssh,
		"rdp":        rdp,
		"vnc":        vnc,
		"telnet":     telnet,
		"kubernetes": kubernetes,
		"all":        ssh + rdp + vnc + telnet + kubernetes,
	}
	return Success(c, m)
}

func (api OverviewApi) OverviewDateCounterEndPoint(c echo.Context) error {
	d := c.QueryParam("d")
	var days = 7
	if d == "month" {
		days = 30
	}
	// 统计区间含今天：从 days-1 天前的 0 点开始（原来是 days 天前的此刻起、到昨天为止，今天永远不出现）
	now := time.Now()
	lastDate := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).AddDate(0, 0, -(days - 1))
	// 最近一月登录次数、活跃用户：来自全局的登录日志，只有系统级用户能看（其他用户显示为 0）
	var loginLogCounters, userCounters []dto.DateCounter
	if overviewSystemUser(c) {
		var err error
		if loginLogCounters, err = repository.LoginLogRepository.CountWithGroupByLoginTime(Ctx(c), lastDate); err != nil {
			return err
		}
		if userCounters, err = repository.LoginLogRepository.CountWithGroupByLoginTimeAndUsername(Ctx(c), lastDate); err != nil {
			return err
		}
	}
	// 最近一月活跃资产
	sessionCounters, err := repository.SessionRepository.CountWithGroupByLoginTime(Ctx(c), lastDate)
	if err != nil {
		return err
	}

	var counters []dto.DateCounter
	for i := 0; i < days; i++ {
		day := lastDate.AddDate(0, 0, i).Format("2006-01-02")

		var exist = false
		for _, counter := range loginLogCounters {
			if counter.Date == day {
				exist = true
				counters = append(counters, dto.DateCounter{
					Type:  "登录次数",
					Date:  day,
					Value: counter.Value,
				})
				break
			}
		}

		if !exist {
			counters = append(counters, dto.DateCounter{
				Type:  "登录次数",
				Date:  day,
				Value: 0,
			})
		}

		exist = false
		for _, counter := range userCounters {
			if counter.Date == day {
				exist = true
				counters = append(counters, dto.DateCounter{
					Type:  "活跃用户",
					Date:  day,
					Value: counter.Value,
				})
				break
			}
		}

		if !exist {
			counters = append(counters, dto.DateCounter{
				Type:  "活跃用户",
				Date:  day,
				Value: 0,
			})
		}

		exist = false
		for _, counter := range sessionCounters {
			if counter.Date == day {
				exist = true
				counters = append(counters, dto.DateCounter{
					Type:  "活跃资产",
					Date:  day,
					Value: counter.Value,
				})
				break
			}
		}

		if !exist {
			counters = append(counters, dto.DateCounter{
				Type:  "活跃资产",
				Date:  day,
				Value: 0,
			})
		}
	}

	return Success(c, counters)
}

func (api OverviewApi) OverviewPS(c echo.Context) error {
	//memoryStat, err := mem.VirtualMemory()
	//if err != nil {
	//	return err
	//}
	//avgStat, err := load.Avg()
	//if err != nil {
	//	return err
	//}
	//
	//cpuCount, err := cpu.Counts(true)
	//if err != nil {
	//	return err
	//}
	//
	//percent, err := cpu.Percent(time.Second, false)
	//if err != nil {
	//	return err
	//}
	//
	//var bytesRead uint64 = 0
	//var bytesWrite uint64 = 0
	//
	//diskIO, err := disk.IOCounters()
	//if err != nil {
	//	return err
	//}
	//for _, v := range diskIO {
	//	bytesRead += v.ReadBytes
	//	bytesWrite += v.WriteBytes
	//}
	//
	//var bytesSent uint64 = 0
	//var bytesRecv uint64 = 0
	//netIO, err := net.IOCounters(true)
	//if err != nil {
	//	return err
	//}
	//for _, v := range netIO {
	//	bytesSent += v.BytesSent
	//	bytesRecv += v.BytesRecv
	//}

	//return Success(c, Map{
	//	"mem": Map{
	//		"total":       memoryStat.Total,
	//		"usedPercent": memoryStat.UsedPercent,
	//	},
	//	"cpu": Map{
	//		"count":       cpuCount,
	//		"loadAvg":     avgStat,
	//		"usedPercent": percent[0],
	//	},
	//	"diskIO": Map{
	//		"bytesRead":  bytesRead,
	//		"bytesWrite": bytesWrite,
	//	},
	//	"netIO": Map{
	//		"bytesSent": bytesSent,
	//		"bytesRecv": bytesRecv,
	//	},
	//})

	return Success(c, stat.SystemLoad)
}

// overviewSystemUser 当前用户是系统级用户（超级管理员或持有系统级角色）
func overviewSystemUser(c echo.Context) bool {
	account, ok := GetCurrentAccount(c)
	return ok && service.OrgService.HasSystemRole(account.ID)
}
