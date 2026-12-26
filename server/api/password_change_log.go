// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strconv"
	"strings"
	"time"

	"next-terminal/server/common/maps"
	"next-terminal/server/i18n"
	"next-terminal/server/model"
	"next-terminal/server/repository"

	"github.com/labstack/echo/v4"
)

// PasswordChangeLogApi 改密日志：只读，可按条件导出；与操作日志一样不提供删除
type PasswordChangeLogApi struct{}

func passwordChangeLogQuery(c echo.Context) repository.PasswordChangeLogQuery {
	q := repository.PasswordChangeLogQuery{
		Category: c.QueryParam("category"),
		Action:   c.QueryParam("action"),
		Keyword:  c.QueryParam("keyword"),
		Success:  c.QueryParam("success"),
	}
	// 时间范围用 Unix 毫秒，避免时区歧义
	if ms, err := strconv.ParseInt(c.QueryParam("from"), 10, 64); err == nil && ms > 0 {
		q.From = time.UnixMilli(ms)
	}
	if ms, err := strconv.ParseInt(c.QueryParam("to"), 10, 64); err == nil && ms > 0 {
		q.To = time.UnixMilli(ms)
	}
	return q
}

func (api PasswordChangeLogApi) PagingEndpoint(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	items, total, err := repository.PasswordChangeLogRepository.Find(Ctx(c), pageIndex, pageSize, passwordChangeLogQuery(c))
	if err != nil {
		return err
	}
	return Success(c, maps.Map{"total": total, "items": items})
}

// passwordLogActionNames 导出时的动作名称（按系统语言翻译）
var passwordLogActionNames = map[string]string{
	model.PasswordLogSelf:       "自助修改",
	model.PasswordLogForced:     "强制修改",
	model.PasswordLogAdminReset: "管理员重置",
	model.PasswordLogCliReset:   "命令行重置",
	model.PasswordLogAssetEdit:  "编辑资产",
	model.PasswordLogAccount:    "编辑资产账号",
	model.PasswordLogCredential: "编辑授权凭证",
	model.PasswordLogRotate:     "自动改密",
}

var passwordLogFieldNames = map[string]string{"password": "密码", "private-key": "私钥", "passphrase": "私钥口令"}

// ExportEndpoint 按当前筛选条件导出 CSV（带 BOM，Excel 可直接打开）
func (api PasswordChangeLogApi) ExportEndpoint(c echo.Context) error {
	items, err := repository.PasswordChangeLogRepository.FindForExport(Ctx(c), passwordChangeLogQuery(c), operationLogExportLimit)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF")
	w := csv.NewWriter(&buf)
	header := []string{"时间", "类别", "方式", "对象", "账号", "修改内容", "操作人", "来源 IP", "结果", "失败原因"}
	for i := range header {
		header[i] = i18n.T(header[i])
	}
	_ = w.Write(header)
	for _, it := range items {
		category := i18n.T("用户密码")
		if it.Category == model.PasswordLogCategoryAsset {
			category = i18n.T("资产账号")
		}
		action := it.Action
		if name, ok := passwordLogActionNames[it.Action]; ok {
			action = i18n.T(name)
		}
		var fields []string
		for _, f := range strings.Split(it.Fields, ",") {
			if name, ok := passwordLogFieldNames[f]; ok {
				fields = append(fields, i18n.T(name))
			}
		}
		operator := it.OperatorName
		if operator == "" {
			operator = i18n.T("系统")
		}
		result := i18n.T("成功")
		if !it.Success {
			result = i18n.T("失败")
		}
		writeCSVRow(w, []string{
			it.Created.Format("2006-01-02 15:04:05"), category, action, it.TargetName, it.AccountName,
			strings.Join(fields, " / "), operator, it.ClientIP, result, i18n.Msg(it.Reason),
		})
	}
	w.Flush()
	name := fmt.Sprintf("password-change-logs-%s.csv", time.Now().Format("20060102-150405"))
	c.Response().Header().Set(echo.HeaderContentDisposition, `attachment; filename="`+name+`"`)
	return c.Blob(200, "text/csv; charset=utf-8", buf.Bytes())
}
