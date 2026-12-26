// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package task

import (
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/global/session"
	"next-terminal/server/service"
	"next-terminal/server/utils"
	"strconv"
	"time"

	"github.com/shirou/gopsutil/v3/load"

	"next-terminal/server/log"
	"next-terminal/server/repository"

	"next-terminal/server/global/stat"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/mem"
	"github.com/shirou/gopsutil/v3/net"
)

type Ticker struct {
}

func NewTicker() *Ticker {
	return &Ticker{}
}

func (t *Ticker) SetupTicker() {

	// 每隔一小时删除一次未使用的会话信息，并清理过期的站内通知
	unUsedSessionTicker := time.NewTicker(time.Minute * 60)
	go func() {
		for range unUsedSessionTicker.C {
			t.deleteUnUsedSession()
			service.NotificationService.DeleteExpired()
		}
	}()

	// 每隔6小时删除超过时长限制的会话
	timeoutSessionTicker := time.NewTicker(time.Hour * 6)
	go func() {
		for range timeoutSessionTicker.C {
			deleteOutTimeSession()
			deleteOutTimeLoginLog()
			deleteOutTimeJobLog()
		}
	}()

	// 每 30 秒检查在线会话：授权失效（取消或过期）、空闲超时、超过最长时长的会话断开；
	// 连接已不存在但仍标记为在线的会话改为已断开
	sessionPolicyTicker := time.NewTicker(30 * time.Second)
	go func() {
		for range sessionPolicyTicker.C {
			service.SessionService.EnforceSessionPolicies()
			service.SessionService.MarkOrphanedSessions()
		}
	}()

	// LDAP 定时同步：每 10 分钟检查一次是否到了设置的同步间隔
	ldapSyncTicker := time.NewTicker(10 * time.Minute)
	go func() {
		for range ldapSyncTicker.C {
			service.LdapService.ScheduledSync()
		}
	}()

	systemLoader := time.NewTicker(time.Second * 5)
	go func() {
		for range systemLoader.C {
			err := systemLoad()
			if err != nil {
				log.Error("采集系统负载失败", log.NamedError("err", err))
			}
		}
	}()
}

func systemLoad() error {

	beforeBytesRead, beforeBytesWrite, err := ioCounter()
	if err != nil {
		return err
	}

	beforeBytesSent, beforeBytesRecv, err := netCounter()
	if err != nil {
		return err
	}

	percent, err := cpu.Percent(time.Second, false)
	if err != nil {
		return err
	}

	afterBytesSent, afterBytesRecv, err := netCounter()
	if err != nil {
		return err
	}

	afterBytesRead, afterBytesWrite, err := ioCounter()
	if err != nil {
		return err
	}

	now := time.Now().Format("15:04:05")

	usage, err := disk.Usage("/")
	if err != nil {
		return err
	}

	stat.SystemLoad.Disk.Total = usage.Total
	stat.SystemLoad.Disk.Used = usage.Used
	stat.SystemLoad.Disk.Available = usage.Total - usage.Used
	stat.SystemLoad.Disk.UsedPercent = float64(usage.Used) * 100 / float64(usage.Total)

	if stat.SystemLoad.Cpu.Count == 0 {
		cpuCount, err := cpu.Counts(true)
		if err != nil {
			return err
		}
		stat.SystemLoad.Cpu.Count = cpuCount

		phyCpuCount, err := cpu.Counts(false)
		if err != nil {
			return err
		}
		stat.SystemLoad.Cpu.PhyCount = phyCpuCount

		infoStats, err := cpu.Info()
		if err != nil {
			return err
		}

		for _, info := range infoStats {
			stat.SystemLoad.Cpu.Info = append(stat.SystemLoad.Cpu.Info, &stat.CpuInfo{
				ModelName: info.ModelName,
				CacheSize: info.CacheSize,
				MHZ:       info.Mhz,
			})
		}
	}

	stat.SystemLoad.Cpu.UsedPercent = percent[0]

	stat.SystemLoad.CpuStat = append(stat.SystemLoad.CpuStat, stat.NewStat(now, utils.Decimal(stat.SystemLoad.Cpu.UsedPercent)))
	if len(stat.SystemLoad.CpuStat) > 30 {
		stat.SystemLoad.CpuStat = stat.SystemLoad.CpuStat[1:]
	}

	avgStat, err := load.Avg()
	if err != nil {
		return err
	}

	stat.SystemLoad.LoadStat = &stat.LoadStat{
		Load1:   avgStat.Load1,
		Load5:   avgStat.Load5,
		Load15:  avgStat.Load15,
		Percent: avgStat.Load1 / float64(stat.SystemLoad.Cpu.Count),
	}

	memoryStat, err := mem.VirtualMemory()
	if err != nil {
		return err
	}

	stat.SystemLoad.Mem.Total = memoryStat.Total
	stat.SystemLoad.Mem.Available = memoryStat.Available
	stat.SystemLoad.Mem.Used = memoryStat.Used
	stat.SystemLoad.Mem.UsedPercent = memoryStat.UsedPercent

	stat.SystemLoad.MemStat = append(stat.SystemLoad.MemStat, stat.NewStat(now, utils.Decimal(stat.SystemLoad.Mem.UsedPercent)))
	if len(stat.SystemLoad.MemStat) > 30 {
		stat.SystemLoad.MemStat = stat.SystemLoad.MemStat[1:]
	}

	stat.SystemLoad.DiskIOStat = append(stat.SystemLoad.DiskIOStat, stat.NewIOStat(now, afterBytesRead-beforeBytesRead, afterBytesWrite-beforeBytesWrite))
	if len(stat.SystemLoad.DiskIOStat) > 30 {
		stat.SystemLoad.DiskIOStat = stat.SystemLoad.DiskIOStat[1:]
	}

	stat.SystemLoad.NetIOStat = append(stat.SystemLoad.NetIOStat, stat.NewIOStat(now, afterBytesRecv-beforeBytesRecv, afterBytesSent-beforeBytesSent))
	if len(stat.SystemLoad.NetIOStat) > 30 {
		stat.SystemLoad.NetIOStat = stat.SystemLoad.NetIOStat[1:]
	}

	return nil
}

func ioCounter() (bytesRead, bytesWrite uint64, err error) {
	diskIO, err := disk.IOCounters()
	if err != nil {
		return 0, 0, err
	}
	for _, v := range diskIO {
		bytesRead += v.ReadBytes
		bytesWrite += v.WriteBytes
	}

	return bytesRead, bytesWrite, nil
}

func netCounter() (bytesSent, bytesRecv uint64, err error) {
	netIO, err := net.IOCounters(true)
	if err != nil {
		return 0, 0, err
	}
	for _, v := range netIO {
		bytesSent += v.BytesSent
		bytesRecv += v.BytesRecv
	}
	return bytesSent, bytesRecv, nil
}

func (t *Ticker) deleteUnUsedSession() {
	sessions, err := repository.SessionRepository.FindByStatusIn(orgctx.Background(), []string{nt.NoConnect, nt.Connecting})
	if err != nil {
		log.Error("查询会话列表失败", log.NamedError("err", err))
		return
	}
	if len(sessions) > 0 {
		now := time.Now()
		var ids []string
		for i := range sessions {
			// 创建时间为零值的是旧版本留下的记录，同样视为过期
			// 仍在会话管理器中的是在线会话，不能删除（会连带删掉正在写入的录像）
			if session.GlobalSessionManager.GetById(sessions[i].ID) != nil {
				continue
			}
			if now.Sub(sessions[i].ConnectedTime.Time) > time.Hour*1 {
				ids = append(ids, sessions[i].ID)
			}
		}
		// 经由 DeleteByIds 一并删除录像目录和命令记录（原实现只删数据库记录）
		if len(ids) > 0 {
			if err := service.SessionService.DeleteByIds(orgctx.Background(), ids); err != nil {
				log.Error("删除未连接会话失败", log.NamedError("err", err))
			}
		}
	}
}

func deleteOutTimeSession() {
	property, err := repository.PropertyRepository.FindByName(orgctx.Background(), "session-saved-limit")
	if err != nil {
		return
	}
	if property.Value == "" || property.Value == "-" {
		return
	}
	limit, err := strconv.Atoi(property.Value)
	if err != nil {
		return
	}
	sessions, err := repository.SessionRepository.FindOutTimeSessions(orgctx.Background(), limit)
	if err != nil {
		return
	}

	if len(sessions) > 0 {
		var ids []string
		for i := range sessions {
			ids = append(ids, sessions[i].ID)
		}
		err := service.SessionService.DeleteByIds(orgctx.Background(), ids)
		if err != nil {
			log.Error("删除离线会话失败", log.NamedError("err", err))
		}
	}
}

func deleteOutTimeLoginLog() {
	property, err := repository.PropertyRepository.FindByName(orgctx.Background(), "login-log-saved-limit")
	if err != nil {
		return
	}
	if property.Value == "" || property.Value == "-" {
		return
	}
	limit, err := strconv.Atoi(property.Value)
	if err != nil {
		log.Warn("获取删除登录日志保留时常失败", log.NamedError("err", err))
		return
	}

	loginLogs, err := repository.LoginLogRepository.FindOutTimeLog(orgctx.Background(), limit)
	if err != nil {
		log.Warn("获取登录日志失败", log.NamedError("err", err))
		return
	}

	if len(loginLogs) > 0 {
		for i := range loginLogs {
			err := repository.LoginLogRepository.DeleteById(orgctx.Background(), loginLogs[i].ID)
			if err != nil {
				log.Warn("删除登录日志失败", log.NamedError("err", err))
			}
		}
	}
}

func deleteOutTimeJobLog() {
	property, err := repository.PropertyRepository.FindByName(orgctx.Background(), "cron-log-saved-limit")
	if err != nil {
		return
	}
	if property.Value == "" || property.Value == "-" {
		return
	}
	limit, err := strconv.Atoi(property.Value)
	if err != nil {
		return
	}

	jobLogs, err := repository.JobLogRepository.FindOutTimeLog(orgctx.Background(), limit)
	if err != nil {
		return
	}

	if len(jobLogs) > 0 {
		for i := range jobLogs {
			err := repository.JobLogRepository.DeleteById(orgctx.Background(), jobLogs[i].ID)
			if err != nil {
				log.Error("删除计划日志失败", log.NamedError("err", err))
			}
		}
	}
}
