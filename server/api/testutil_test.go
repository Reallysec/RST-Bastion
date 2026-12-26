// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"next-terminal/server/common/nt"
	"next-terminal/server/dto"
	"next-terminal/server/global/cache"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
)

type envelope struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func call(t *testing.T, h echo.HandlerFunc, method, target, body string) (*httptest.ResponseRecorder, envelope) {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	}
	rec := httptest.NewRecorder()
	if err := h(echo.New().NewContext(req, rec)); err != nil {
		t.Fatal(err)
	}
	var env envelope
	if strings.HasPrefix(rec.Header().Get(echo.HeaderContentType), echo.MIMEApplicationJSON) {
		_ = json.Unmarshal(rec.Body.Bytes(), &env)
	}
	return rec, env
}

func setTestProps(t *testing.T, props map[string]interface{}) {
	t.Helper()
	if err := service.PropertyService.Update(props); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		reset := map[string]interface{}{}
		for k := range props {
			reset[k] = ""
		}
		_ = service.PropertyService.Update(reset)
	})
}

func callReq(t *testing.T, h echo.HandlerFunc, req *http.Request) (*httptest.ResponseRecorder, envelope) {
	t.Helper()
	rec := httptest.NewRecorder()
	if err := h(echo.New().NewContext(req, rec)); err != nil {
		t.Fatal(err)
	}
	var env envelope
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	return rec, env
}

func loginLogs(t *testing.T, ip string) []model.LoginLog {
	t.Helper()
	logs, _, err := repository.LoginLogRepository.Find(tctx, 1, 100, "", ip, "")
	if err != nil {
		t.Fatal(err)
	}
	return logs
}

func callIP(t *testing.T, h echo.HandlerFunc, target, body, ip string) envelope {
	t.Helper()
	req := httpRequest(http.MethodPost, target, body)
	req.RemoteAddr = ip + ":40000"
	_, env := callReq(t, h, req)
	return env
}

func httpRequest(method, target, body string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	return req
}

// asUser 以该账号的登录令牌调用接口
func asUser(t *testing.T, h echo.HandlerFunc, u *model.User, path, body, ip string) envelope {
	t.Helper()
	token := "test-" + service.NewToken()
	cache.TokenManager.Set(token, dto.Authorization{Token: token, Type: nt.LoginToken, User: u}, time.Minute)
	t.Cleanup(func() { cache.TokenManager.Delete(token) })
	req := httpRequest(http.MethodPost, path, body)
	req.Header.Set(nt.Token, token)
	req.Header.Set(echo.HeaderXRealIP, ip)
	_, env := callReq(t, h, req)
	return env
}

func createLocalUser(t *testing.T, prefix, totpSecret string) model.User {
	t.Helper()
	hash, _ := utils.Encoder.Encode([]byte("Passw0rd!x"))
	u := model.User{ID: utils.UUID(), Username: prefix + service.NewToken()[:8], Password: string(hash), Type: nt.TypeUser, Status: nt.StatusEnabled,
		Source: nt.SourceLocal, TOTPSecret: totpSecret, PasswordChangedAt: time.Now().UnixMilli()}
	if err := repository.UserRepository.Create(tctx, &u); err != nil {
		t.Fatal(err)
	}
	// 与正常建号一致：加入默认组织
	if err := service.OrgService.JoinOnCreate(tctx, u.ID, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.UserService.DeleteUserById(u.ID) })
	return u
}
