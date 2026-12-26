// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"next-terminal/server/branding"
	"next-terminal/server/common/nt"
	"next-terminal/server/config"
	"next-terminal/server/dto"
	"next-terminal/server/global/cache"
	"next-terminal/server/model"
	"next-terminal/server/release"
	"next-terminal/server/service"
	"next-terminal/server/upgrade"
	"next-terminal/server/utils"

	"github.com/labstack/echo/v4"
)

// upgradeEnv 当前版本为 current、升级助手在线的环境
func upgradeEnv(t *testing.T, current string) upgrade.Dir {
	t.Helper()
	oldRelease, oldDir := branding.Release, config.GlobalCfg.Update.UpdaterDir
	d := upgrade.Dir(t.TempDir())
	branding.Release, config.GlobalCfg.Update.UpdaterDir = current, string(d)
	t.Cleanup(func() { branding.Release, config.GlobalCfg.Update.UpdaterDir = oldRelease, oldDir })
	if err := os.MkdirAll(d.Path(upgrade.InboxDir), 0o700); err != nil {
		t.Fatal(err)
	}
	writeJob(t, d, nil)
	return d
}

func writeJob(t *testing.T, d upgrade.Dir, j *upgrade.Job) {
	t.Helper()
	if err := d.WriteStatus(&upgrade.Status{UpdaterVersion: "1.4.0", HeartbeatAt: time.Now(), Job: j}); err != nil {
		t.Fatal(err)
	}
}

func placeUpload(t *testing.T, d upgrade.Dir, info uploadInfo) {
	t.Helper()
	b, _ := json.Marshal(info)
	if err := os.WriteFile(d.Path(upgrade.PackageFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.Path(upgrade.UploadInfo), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func upgradeCall(t *testing.T, h echo.HandlerFunc, tokenType, userId, body string, data any) (int, string) {
	t.Helper()
	token := utils.UUID()
	cache.TokenManager.Set(token, dto.Authorization{Type: tokenType, Token: token, User: &model.User{ID: userId, Username: "admin"}}, cache.NoExpiration)
	t.Cleanup(func() { cache.TokenManager.Delete(token) })
	req := httptest.NewRequest("POST", "/upgrade", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Auth-Token", token)
	rec := httptest.NewRecorder()
	if err := h(echo.New().NewContext(req, rec)); err != nil {
		t.Fatal(err)
	}
	res := struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    any    `json:"data"`
	}{Data: data}
	if err := json.NewDecoder(rec.Body).Decode(&res); err != nil {
		t.Fatal(err)
	}
	return res.Code, res.Message
}

// 访问令牌和普通管理员不能升级：不只是返回错误，也不能写出升级请求或删除已上传的包
func TestUpgradeOperatorRequired(t *testing.T) {
	d := upgradeEnv(t, "1.4.0")
	placeUpload(t, d, uploadInfo{Version: "1.5.0"})
	api := UpgradeApi{}
	start := `{"source":"offline","version":"1.5.0"}`
	for name, who := range map[string][2]string{"access token": {nt.AccessToken, service.SuperAdminID}, "other admin": {nt.LoginToken, "someone"}} {
		if code, _ := upgradeCall(t, api.UpgradeStartEndpoint, who[0], who[1], start, nil); code != 403 {
			t.Errorf("%s: start code = %d", name, code)
		}
		if d.PendingRequest() {
			t.Fatalf("%s: upgrade request written", name)
		}
		if code, _ := upgradeCall(t, api.UpgradePackageDeleteEndpoint, who[0], who[1], "", nil); code != 403 {
			t.Errorf("%s: delete code = %d", name, code)
		}
		if _, err := os.Stat(d.Path(upgrade.PackageFile)); err != nil {
			t.Fatalf("%s: package deleted", name)
		}
	}
	if code, msg := upgradeCall(t, api.UpgradeStartEndpoint, nt.LoginToken, service.SuperAdminID, start, nil); code != 1 || !d.PendingRequest() {
		t.Fatalf("super admin: %d %s", code, msg)
	}
}

type upgradeView struct {
	Upload   *uploadInfo     `json:"upload"`
	History  []upgradeRecord `json:"history"`
	Versions []release.Note  `json:"versions"`
}

type noticeView struct {
	Updated *versionChange `json:"updated"`
}

func getUpgrade(t *testing.T) (v upgradeView) {
	t.Helper()
	upgradeCall(t, UpgradeApi{}.UpgradeGetEndpoint, nt.LoginToken, service.SuperAdminID, "", &v)
	return
}

func getUpdated(t *testing.T) *versionChange {
	t.Helper()
	var v noticeView
	upgradeCall(t, UpgradeApi{}.UpgradeNoticeEndpoint, nt.LoginToken, service.SuperAdminID, "", &v)
	return v.Updated
}

func clearUpgradeLogs(t *testing.T) {
	t.Helper()
	wipe := func() {
		if err := tdb().Where("1 = 1").Delete(&model.UpgradeLog{}).Error; err != nil {
			t.Fatal(err)
		}
	}
	wipe()
	t.Cleanup(wipe)
}

func versions(notes []release.Note) string {
	var v []string
	for _, n := range notes {
		v = append(v, n.Version)
	}
	return strings.Join(v, " ")
}

// boot 模拟以 version 启动服务
func boot(version string) {
	branding.Release = version
	trackRelease(tctx)
	auditUpgradeResult(tctx)
}

func TestFreshInstallHasNoUpdate(t *testing.T) {
	clearUpgradeLogs(t)
	upgradeEnv(t, "1.4.0")
	boot("1.4.0")
	boot("1.4.0")
	if u := getUpdated(t); u != nil {
		t.Fatalf("notice on a fresh install: %+v", u)
	}
	if v := getUpgrade(t); len(v.History) != 0 || versions(v.Versions) != "1.4.0" {
		t.Fatalf("fresh install: %+v", v)
	}
}

// 失败并回滚的更新：说明在发起时存下，结果和原因正确，不提示已更新。
// 版本号取得比真实版本高：否则内置的更新说明会混进来，每发一个新版本测试就要改
func TestRolledBackUpdate(t *testing.T) {
	clearUpgradeLogs(t)
	d := upgradeEnv(t, "90.0.0")
	boot("90.0.0")
	placeUpload(t, d, uploadInfo{Version: "90.2.0", Notes: []release.Note{{Version: "90.2.0", NotesZh: "六"}, {Version: "90.1.0", NotesZh: "五"}, {Version: "90.0.0", NotesZh: "四"}}})
	if v := getUpgrade(t); v.Upload == nil || versions(v.Upload.Notes) != "90.2.0 90.1.0" {
		t.Fatalf("upload = %+v", v.Upload)
	}
	if code, msg := upgradeCall(t, UpgradeApi{}.UpgradeStartEndpoint, nt.LoginToken, service.SuperAdminID, `{"source":"offline","version":"90.2.0"}`, nil); code != 1 {
		t.Fatal(msg)
	}
	req, err := d.TakeRequest()
	if err != nil {
		t.Fatal(err)
	}
	end := time.Now()
	writeJob(t, d, &upgrade.Job{ID: req.ID, Source: req.Source, From: "90.0.0", To: "90.2.0", RequestedBy: "admin", State: upgrade.StateRolledBack,
		Backup: "upgrade-1", Error: "没有正常启动：HTTP 500", StartedAt: end, FinishedAt: &end})
	boot("90.0.0")
	boot("90.0.0")
	h := getUpgrade(t).History
	if len(h) != 1 || h[0].Result != upgrade.StateRolledBack || h[0].From != "90.0.0" || h[0].Source != "offline" || h[0].Username != "admin" ||
		h[0].Reason != "没有正常启动：HTTP 500" || versions(h[0].Notes) != "90.2.0 90.1.0" {
		t.Fatalf("history = %+v", h)
	}
	if u := getUpdated(t); u != nil {
		t.Fatalf("notice after a rollback: %+v", u)
	}
}

// 从还没有版本记录的旧版本一键升级上来：有提示和记录，且只记一次；确认后不再提示
func TestOneClickUpdateFromOldRelease(t *testing.T) {
	clearUpgradeLogs(t)
	d := upgradeEnv(t, "1.4.0")
	job := &upgrade.Job{ID: upgrade.NewID(), Source: "online", From: "1.4.0-rc.1", To: "1.4.0", RequestedBy: "admin", State: upgrade.StateRunning, StartedAt: time.Now()}
	writeJob(t, d, job)
	boot("1.4.0") // 健康检查还没结束
	if h := getUpgrade(t).History; len(h) != 0 {
		t.Fatalf("recorded before the job finished: %+v", h)
	}
	end := time.Now()
	job.State, job.FinishedAt = upgrade.StateSucceeded, &end
	writeJob(t, d, job)
	auditUpgradeResult(tctx)
	boot("1.4.0")
	if h := getUpgrade(t).History; len(h) != 1 || h[0].Source != "online" || h[0].From != "1.4.0-rc.1" || versions(h[0].Notes) != "1.4.0" {
		t.Fatalf("history = %+v", h)
	}
	if u := getUpdated(t); u == nil || u.From != "1.4.0-rc.1" || u.To != "1.4.0" || versions(u.Notes) != "1.4.0" {
		t.Fatalf("notice = %+v", u)
	}
	if code, _ := upgradeCall(t, UpgradeApi{}.UpgradeAckEndpoint, nt.AccessToken, service.SuperAdminID, "", nil); code != 403 || getUpdated(t) == nil {
		t.Fatal("access token acknowledged the notice")
	}
	if code, msg := upgradeCall(t, UpgradeApi{}.UpgradeAckEndpoint, nt.LoginToken, service.SuperAdminID, "", nil); code != 1 || getUpdated(t) != nil {
		t.Fatalf("still shown after ack: %d %s", code, msg)
	}
}

// 手动升级没有任务状态：启动时按版本变化记录。连续四次只显示最近三次，没确认的提示合并
func TestManualUpdates(t *testing.T) {
	clearUpgradeLogs(t)
	d := upgradeEnv(t, "1.0.0")
	old := time.Now().Add(-time.Hour)
	for i, v := range []string{"1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0"} {
		if i == 1 { // 很久以前的一键升级任务，与这次手动升级无关
			writeJob(t, d, &upgrade.Job{ID: upgrade.NewID(), Source: "online", From: "1.0.0", To: "1.1.0", State: upgrade.StateSucceeded, StartedAt: old, FinishedAt: &old})
			_ = d.SetAudited(mustJob(t, d).ID)
		}
		boot(v)
		time.Sleep(5 * time.Millisecond)
	}
	h := getUpgrade(t).History
	if len(h) != 3 || h[0].To != "1.4.0" || h[2].From != "1.1.0" || h[0].Source != "cli" || h[0].Result != upgrade.StateSucceeded {
		t.Fatalf("history = %+v", h)
	}
	if u := getUpdated(t); u == nil || u.From != "1.0.0" || u.To != "1.4.0" {
		t.Fatalf("notice = %+v", u)
	}
	boot("1.3.0") // 手动换回旧版本：不提示，也不算更新
	if u := getUpdated(t); u != nil {
		t.Fatalf("notice after a downgrade: %+v", u)
	}
	if h := getUpgrade(t).History; h[0].To != "1.4.0" {
		t.Fatalf("downgrade recorded: %+v", h[0])
	}
}

func mustJob(t *testing.T, d upgrade.Dir) *upgrade.Job {
	t.Helper()
	st, err := d.ReadStatus()
	if err != nil || st.Job == nil {
		t.Fatal(err)
	}
	return st.Job
}
