// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package middleware

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"

	"next-terminal/server/api"
	"next-terminal/server/common"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/model"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/labstack/echo/v4"
)

// 会话运行中的高频请求，由会话审计记录，不进操作日志
var operationLogSkip = map[string]bool{
	"POST /sessions":             true,
	"POST /sessions/:id/connect": true,
	"POST /sessions/:id/resize":  true,
	"POST /sessions/:id/ls":      true,
}

const maxCapturedBody = 64 << 10

// capturingWriter 截取响应开头，用于判断接口返回的 code（接口统一 HTTP 200 + code 字段）
type capturingWriter struct {
	http.ResponseWriter
	buf bytes.Buffer
}

func (w *capturingWriter) Write(b []byte) (int, error) {
	if room := 2048 - w.buf.Len(); room > 0 {
		if len(b) < room {
			room = len(b)
		}
		w.buf.Write(b[:room])
	}
	return w.ResponseWriter.Write(b)
}

func (w *capturingWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *capturingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, errors.New("hijack not supported")
}

// OperationLog 记录登录用户的修改类请求：操作人、来源 IP、操作名称、脱敏后的参数和结果。
// 必须注册在 Auth 与 Gzip 之后，才能拿到当前用户并看到未压缩的响应。
func OperationLog(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		req := c.Request()
		switch req.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			return next(c)
		}
		if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
			return next(c)
		}
		route := c.Path()
		if route == "" || operationLogSkip[req.Method+" "+route] {
			return next(c)
		}
		account, ok := api.GetCurrentAccount(c)
		if !ok || account == nil {
			return next(c)
		}

		var body []byte
		contentType := req.Header.Get(echo.HeaderContentType)
		if req.Body != nil && !strings.HasPrefix(strings.ToLower(contentType), "multipart/") {
			body, _ = io.ReadAll(io.LimitReader(req.Body, maxCapturedBody))
			req.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), req.Body))
		}

		cw := &capturingWriter{ResponseWriter: c.Response().Writer}
		c.Response().Writer = cw
		err := next(c)
		c.Response().Writer = cw.ResponseWriter

		success, message := true, ""
		if err != nil {
			success, message = false, err.Error()
		} else {
			var r struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			}
			if json.Unmarshal(cw.buf.Bytes(), &r) == nil && r.Code != 0 && r.Code != 1 {
				success, message = false, r.Message
			}
		}
		if len(message) > 1000 {
			message = message[:1000]
		}

		action := service.OperationLogService.Action(req.Method, route)
		if action == "" {
			action = req.Method + " " + route
		}
		service.OperationLogService.Record(&model.OperationLog{
			ID:       utils.UUID(),
			OrgId:    orgctx.OrgID(req.Context()),
			UserId:   account.ID,
			Username: account.Username,
			Nickname: account.Nickname,
			ClientIP: c.RealIP(),
			Method:   req.Method,
			Path:     route,
			URI:      req.URL.Path,
			Action:   action,
			Params:   service.MaskParams(contentType, body, req.URL.Query()),
			Success:  success,
			Message:  message,
			Created:  common.NowJsonTime(),
		})
		return err
	}
}
