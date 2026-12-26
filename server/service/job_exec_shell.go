// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"encoding/json"
	"errors"
	"next-terminal/server/i18n"
	"strings"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/term"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"

	"gorm.io/gorm"
)

type ShellJob struct {
	ID          string
	OrgId       string // 任务所属组织：定时执行时在该组织内查找资产、写日志
	Mode        string
	ResourceIds string
	Metadata    string
}

type MetadataShell struct {
	Shell string
}

func (r ShellJob) Run() {
	if r.ID == "" {
		return
	}
	switch r.Mode {
	case nt.JobModeAll:
		assets, _ := repository.AssetRepository.FindByProtocol(jobCtx(r.OrgId), "ssh")
		r.executeShellByAssets(assets)
	case nt.JobModeCustom:
		assets, _ := repository.AssetRepository.FindByProtocolAndIds(jobCtx(r.OrgId), "ssh", strings.Split(r.ResourceIds, ","))
		r.executeShellByAssets(assets)
	case nt.JobModeSelf:
		r.executeShellByLocal()
	}
}

func (r ShellJob) executeShellByAssets(assets []model.Asset) {
	if len(assets) == 0 {
		return
	}

	var metadataShell MetadataShell
	err := json.Unmarshal([]byte(r.Metadata), &metadataShell)
	if err != nil {
		log.Error("JSON数据解析失败", log.String("err", err.Error()))
		return
	}

	// 带缓冲：单个资产查询失败时直接写入结果并继续下一个，不会在无人接收时阻塞
	msgChan := make(chan string, len(assets))
	for i := range assets {
		asset, err := AssetService.FindByIdAndDecrypt(jobCtx(r.OrgId), assets[i].ID)
		if err != nil {
			msgChan <- i18n.Tf("资产「%v」Shell执行失败，查询数据异常「%v」", assets[i].Name, err.Error())
			continue
		}

		var (
			username   = asset.Username
			password   = asset.Password
			privateKey = asset.PrivateKey
			passphrase = asset.Passphrase
			ip         = asset.IP
			port       = asset.Port
		)

		if asset.AccountType == "credential" {
			credential, err := CredentialService.FindByIdAndDecrypt(jobCtx(r.OrgId), asset.CredentialId)
			if err != nil {
				msgChan <- i18n.Tf("资产「%v」Shell执行失败，查询授权凭证数据异常「%v」", assets[i].Name, err.Error())
				continue
			}

			if credential.Type == nt.Custom {
				username = credential.Username
				password = credential.Password
			} else {
				username = credential.Username
				privateKey = credential.PrivateKey
				passphrase = credential.Passphrase
			}
		}

		go func() {
			t1 := time.Now()
			result, err := execute(metadataShell.Shell, asset.ID, asset.AccessGatewayId, ip, port, username, password, privateKey, passphrase)
			elapsed := time.Since(t1)
			var msg string
			if err != nil {
				if errors.Is(gorm.ErrRecordNotFound, err) {
					msg = i18n.Tf("资产「%v」Shell执行失败，请检查资产所关联接入网关是否存在，耗时「%v」", asset.Name, elapsed)
				} else {
					msg = i18n.Tf("资产「%v」Shell执行失败，错误内容为：「%v」，耗时「%v」", asset.Name, err.Error(), elapsed)
				}
				log.Debug(msg)
			} else {
				msg = i18n.Tf("资产「%v」Shell执行成功，返回值「%v」，耗时「%v」", asset.Name, result, elapsed)
				log.Debug(msg)
			}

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

func (r ShellJob) executeShellByLocal() {
	var metadataShell MetadataShell
	err := json.Unmarshal([]byte(r.Metadata), &metadataShell)
	if err != nil {
		log.Error("JSON数据解析失败", log.String("err", err.Error()))
		return
	}

	now := time.Now()
	var msg = ""
	log.Debug("run local command", log.String("cmd", metadataShell.Shell))
	output, outerr, err := utils.Exec(metadataShell.Shell)
	if err != nil {
		msg = i18n.Tf("命令执行失败，错误内容为：「%v」，耗时「%v」", err.Error(), time.Since(now).String())
	} else {
		msg = i18n.Tf("命令执行成功，stdout 返回值「%v」，stderr 返回值「%v」，耗时「%v」", output, outerr, time.Since(now).String())
	}

	_ = repository.JobRepository.UpdateLastUpdatedById(jobCtx(r.OrgId), r.ID)
	jobLog := model.JobLog{
		ID:        utils.UUID(),
		JobId:     r.ID,
		Timestamp: common.NowJsonTime(),
		Message:   msg,
	}

	_ = repository.JobLogRepository.Create(jobCtx(r.OrgId), &jobLog)
}

func execute(shell, assetId, accessGatewayId, ip string, port int, username, password, privateKey, passphrase string) (string, error) {
	if accessGatewayId != "" && accessGatewayId != "-" {
		g, err := GatewayService.GetGatewayById(accessGatewayId)
		if err != nil {
			return "", err
		}
		uuid := utils.UUID()
		defer g.CloseSshTunnel(uuid)
		exposedIP, exposedPort, err := g.OpenSshTunnel(uuid, ip, port)
		if err != nil {
			return "", err
		}
		return ExecCommandBySSH(shell, term.AssetHostKeyID(assetId), exposedIP, exposedPort, username, password, privateKey, passphrase)
	} else {
		return ExecCommandBySSH(shell, term.AssetHostKeyID(assetId), ip, port, username, password, privateKey, passphrase)
	}
}

func ExecCommandBySSH(cmd, hostKeyId, ip string, port int, username, password, privateKey, passphrase string) (result string, err error) {
	sshClient, err := term.NewSshClient(hostKeyId, ip, port, username, password, privateKey, passphrase)
	if err != nil {
		return "", err
	}
	defer func() {
		_ = sshClient.Close()
	}()

	session, err := sshClient.NewSession()
	if err != nil {
		return "", err
	}
	defer func() {
		_ = session.Close()
	}()
	//执行远程命令
	combo, err := session.CombinedOutput(cmd)
	if err != nil {
		return "", err
	}
	return string(combo), nil
}
