// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"next-terminal/server/dto"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
)

type BackupApi struct{}

type backupExportRequest struct {
	Passphrase string `json:"passphrase"`
}

// BackupExportEndpoint 导出用口令加密的备份（原实现以 GET 导出明文 JSON，令牌还要放在 URL 里）
func (api BackupApi) BackupExportEndpoint(c echo.Context) error {
	var req backupExportRequest
	if err := c.Bind(&req); err != nil {
		return err
	}
	if len([]rune(req.Passphrase)) < service.MinBackupPassphrase {
		return Fail(c, -1, "备份口令至少 8 位")
	}
	err, backup := service.BackupService.Export(Ctx(c))
	if err != nil {
		return err
	}
	encrypted, err := service.EncryptBackup(backup, req.Passphrase)
	if err != nil {
		return err
	}
	jsonBytes, err := json.Marshal(encrypted)
	if err != nil {
		return err
	}
	c.Response().Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=backup_%s.json", time.Now().Format("20060102150405")))
	return c.Stream(http.StatusOK, echo.MIMEOctetStream, bytes.NewReader(jsonBytes))
}

type backupImportRequest struct {
	// 加密备份的口令；旧版本导出的明文备份不需要
	Passphrase string          `json:"passphrase"`
	File       json.RawMessage `json:"file"`
}

func (api BackupApi) BackupImportEndpoint(c echo.Context) error {
	var req backupImportRequest
	if err := c.Bind(&req); err != nil {
		return err
	}
	var envelope service.EncryptedBackup
	_ = json.Unmarshal(req.File, &envelope)
	var backup dto.Backup
	if envelope.Format != "" {
		if req.Passphrase == "" {
			return Fail(c, -2, "该备份已加密，请输入备份口令")
		}
		b, err := service.DecryptBackup(&envelope, req.Passphrase)
		if err != nil {
			return Fail(c, -1, err.Error())
		}
		backup = *b
	} else if err := json.Unmarshal(req.File, &backup); err != nil {
		return Fail(c, -1, "备份文件为空或格式不正确")
	}
	// 请求体不是备份 JSON（如传错文件）时得到空结构，原来会直接返回“成功”
	b := backup
	if len(b.Users)+len(b.UserGroups)+len(b.Storages)+len(b.Strategies)+len(b.AccessSecurities)+
		len(b.AccessGateways)+len(b.Commands)+len(b.Credentials)+len(b.Assets)+len(b.Jobs)+len(b.Authorised)+len(b.CommandFilters) == 0 {
		return Fail(c, -1, "备份文件为空或格式不正确")
	}
	warnings, err := service.BackupService.Import(Ctx(c), &backup)
	if err != nil {
		return err
	}
	// 返回被跳过的条目说明，前端据此提示
	return Success(c, strings.Join(warnings, "\n"))
}
