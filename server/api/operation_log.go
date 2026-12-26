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
	"next-terminal/server/repository"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
)

type OperationLogApi struct{}

const operationLogExportLimit = 100000

func operationLogQuery(c echo.Context) repository.OperationLogQuery {
	q := repository.OperationLogQuery{
		Username: c.QueryParam("username"),
		ClientIP: c.QueryParam("clientIp"),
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

func (api OperationLogApi) PagingEndpoint(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	items, total, err := repository.OperationLogRepository.Find(Ctx(c), pageIndex, pageSize, operationLogQuery(c))
	if err != nil {
		return err
	}
	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}

// ExportEndpoint 按当前筛选条件导出 CSV（带 BOM，Excel 可直接打开）
func (api OperationLogApi) ExportEndpoint(c echo.Context) error {
	items, err := repository.OperationLogRepository.FindForExport(Ctx(c), operationLogQuery(c), operationLogExportLimit)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF")
	w := csv.NewWriter(&buf)
	// 表头、操作名称、参数里的占位说明、结果和失败原因按系统语言输出
	header := []string{"时间", "用户名", "昵称", "来源 IP", "操作", "请求", "参数", "结果", "失败原因"}
	for i := range header {
		header[i] = i18n.T(header[i])
	}
	_ = w.Write(header)
	for _, it := range items {
		result := i18n.T("成功")
		if !it.Success {
			result = i18n.T("失败")
		}
		action := strings.Split(it.Action, " / ")
		for i := range action {
			action[i] = i18n.T(action[i])
		}
		writeCSVRow(w, []string{
			it.Created.Format("2006-01-02 15:04:05"), it.Username, it.Nickname, it.ClientIP,
			strings.Join(action, " / "), it.Method + " " + it.URI, service.ParamsText(it.Params), result, i18n.Msg(it.Message),
		})
	}
	w.Flush()
	name := fmt.Sprintf("operation-logs-%s.csv", time.Now().Format("20060102-150405"))
	c.Response().Header().Set(echo.HeaderContentDisposition, `attachment; filename="`+name+`"`)
	return c.Blob(200, "text/csv; charset=utf-8", buf.Bytes())
}
