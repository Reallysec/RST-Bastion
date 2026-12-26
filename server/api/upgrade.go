// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"next-terminal/server/branding"
	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/config"
	"next-terminal/server/dto"
	"next-terminal/server/global/cache"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/release"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/upgrade"
	"next-terminal/server/utils"

	"github.com/labstack/echo/v4"
)

// 在线更新：
//   - 新版本提醒：Updates 定时拉取签名的 latest.json，只有签名有效才提示；
//   - 一键升级：服务端只往共享目录 spool/ 写请求和离线包，宿主机上的 root 升级助手（bastion-updater）
//     重新验签后执行，进度写在 status.json。服务端不挂 docker.sock，也不需要任何宿主机权限。
// 只有超级管理员、且必须是控制台登录会话（不接受授权令牌）才能操作，全程写 upgrade_logs。

// Updates 新版本检查；在线检查关闭时 Enabled() 为 false，不发任何请求
var Updates *release.Checker

// upgradeVerifier 测试时替换
var upgradeVerifier = release.DefaultVerifier

var (
	upgradeUploadMu sync.Mutex // 同时只允许一个上传
	upgradeStartMu  sync.Mutex // 串行化发起升级
)

// InitUpgrade 启动新版本检查和升级结果审计，app 启动时调用一次
func InitUpgrade(ctx context.Context) {
	Updates = &release.Checker{
		URL:      config.GlobalCfg.Update.URL,
		Current:  branding.Release,
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		Client:   release.NewHTTPClient(30 * time.Second), // 代理取环境变量 HTTPS_PROXY，与授权客户端一致
		Verifier: release.DefaultVerifier(),
	}
	switch {
	case !Updates.Enabled():
		log.Info("在线更新检查已关闭（update.url 为空）")
	case !release.DefaultVerifier().HasKeys():
		log.Warn("未内置发布公钥，在线更新检查会失败（server/release/keys）")
	}
	trackRelease(ctx)
	go Updates.Run(ctx, time.Minute, 24*time.Hour)
	if upgradeDir() != "" {
		go runUpgradeAudit(ctx, 30*time.Second)
	}
}

func upgradeDir() upgrade.Dir {
	return upgrade.Dir(config.GlobalCfg.Update.UpdaterDir)
}

// uploadInfo 已上传、等待升级的离线包（仅用于展示，升级助手会重新校验）
type uploadInfo struct {
	Version    string    `json:"version"`
	Arch       string    `json:"arch"`
	Size       int64     `json:"size"`
	UploadedAt time.Time `json:"uploadedAt"`
	UploadedBy string    `json:"uploadedBy"`
	// Notes 取自已验签的升级包，返回给前端时只含当前版本之后的
	Notes []release.Note `json:"notes,omitempty"`
}

type updaterInfo struct {
	Available   bool      `json:"available"`
	Version     string    `json:"version"`
	HeartbeatAt time.Time `json:"heartbeatAt"`
}

type updateCheck struct {
	Enabled         bool       `json:"enabled"`
	Latest          string     `json:"latest,omitempty"`
	UpdateAvailable bool       `json:"updateAvailable"`
	PublishedAt     *time.Time `json:"publishedAt,omitempty"`
	DownloadURL     string     `json:"downloadUrl,omitempty"`
	MinUpgradeFrom  string     `json:"minUpgradeFrom,omitempty"`
	DirectUpgrade   bool       `json:"directUpgrade"`
	CheckedAt       *time.Time `json:"checkedAt,omitempty"`
	Error           string     `json:"error,omitempty"`
	ErrorCode       string     `json:"errorCode,omitempty"`
	// Notes 当前版本之后每个版本的说明，新的在前
	Notes []release.Note `json:"releaseNotes,omitempty"`
}

type upgradeResponse struct {
	Current    string             `json:"current"`
	Check      updateCheck        `json:"check"`
	Configured bool               `json:"configured"` // 是否配置了与升级助手共享的目录
	Updater    *updaterInfo       `json:"updater"`
	Job        *upgrade.Job       `json:"job"`
	Pending    bool               `json:"pending"`
	Upload     *uploadInfo        `json:"upload"`
	Logs       []model.UpgradeLog `json:"logs,omitempty"`     // 检查、上传、发起的操作明细
	History    []upgradeRecord    `json:"history,omitempty"`  // 最近三次更新
	Versions   []release.Note     `json:"versions,omitempty"` // 没有更新记录时：当前及之前共三个版本的说明
}

func checkStatus() updateCheck {
	if Updates == nil {
		return updateCheck{}
	}
	st := Updates.Status()
	out := updateCheck{
		Enabled: st.Enabled, Latest: st.Latest, UpdateAvailable: st.UpdateAvailable, PublishedAt: st.PublishedAt,
		DownloadURL: st.DownloadURL, MinUpgradeFrom: st.MinUpgradeFrom, DirectUpgrade: st.DirectUpgrade,
		CheckedAt: st.CheckedAt, Error: st.Error, ErrorCode: st.ErrorCode,
	}
	if st.Manifest != nil {
		out.Notes = st.Manifest.NotesSince(branding.Release)
	}
	return out
}

func upgradeSnapshot() upgradeResponse {
	resp := upgradeResponse{Current: branding.Release, Check: checkStatus()}
	d := upgradeDir()
	if d == "" {
		return resp
	}
	resp.Configured = true
	st, err := d.ReadStatus()
	if err != nil {
		log.Warn("读取升级助手状态失败", log.NamedError("err", err))
	}
	if st != nil {
		resp.Updater = &updaterInfo{Available: st.Fresh(time.Now()), Version: st.UpdaterVersion, HeartbeatAt: st.HeartbeatAt}
		resp.Job = st.Job
	}
	resp.Pending = d.PendingRequest()
	if b, err := os.ReadFile(d.Path(upgrade.UploadInfo)); err == nil {
		var u uploadInfo
		if json.Unmarshal(b, &u) == nil {
			if _, err := os.Stat(d.Path(upgrade.PackageFile)); err == nil {
				u.Notes = release.NotesBetween(branding.Release, u.Version, u.Notes)
				resp.Upload = &u
			}
		}
	}
	return resp
}

type UpgradeApi struct{}

// UpgradeGetEndpoint GET /upgrade：新版本检查结果、升级助手状态、最近的升级记录。不发网络请求。
func (api UpgradeApi) UpgradeGetEndpoint(c echo.Context) error {
	resp := upgradeSnapshot()
	ctx := c.Request().Context()
	resp.Logs, _ = repository.UpgradeLogRepository.Recent(ctx, 20, "check", "upload", "start")
	history, err := upgradeHistory(ctx)
	if err != nil {
		return err
	}
	if resp.History = history; len(history) == 0 {
		resp.Versions = recentVersions()
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	return Success(c, resp)
}

// UpgradeNoticeEndpoint GET /upgrade/notice：有没有新版本（顶栏提醒），以及还没有人确认的更新（更新后提示一次）
func (api UpgradeApi) UpgradeNoticeEndpoint(c echo.Context) error {
	out := map[string]any{"current": branding.Release}
	if st := checkStatus(); st.UpdateAvailable {
		out["latest"] = st.Latest
	}
	updated, err := pendingUpdate(c.Request().Context())
	if err != nil {
		return err
	}
	if updated != nil {
		out["updated"] = updated
	}
	return Success(c, out)
}

// UpgradeAckEndpoint POST /upgrade/ack：确认更新后的提示，之后所有管理员都不再显示
func (api UpgradeApi) UpgradeAckEndpoint(c echo.Context) error {
	if ok, err := requireUpgradeOperator(c); !ok {
		return err
	}
	if err := repository.UpgradeLogRepository.AckVersions(c.Request().Context()); err != nil {
		return err
	}
	return Success(c, nil)
}

// UpgradeCheckEndpoint POST /upgrade/check：立即检查一次（30 秒内限一次）
func (api UpgradeApi) UpgradeCheckEndpoint(c echo.Context) error {
	if ok, err := requireUpgradeOperator(c); !ok {
		return err
	}
	if Updates == nil || !Updates.Enabled() {
		return Fail(c, -1, "在线更新检查已关闭（UPDATE_URL 为空）")
	}
	st, ok := Updates.ForceCheck(c.Request().Context())
	if !ok {
		return Fail(c, -1, "检查过于频繁，请 30 秒后再试")
	}
	result := "ok"
	if st.ErrorCode != "" {
		result = st.ErrorCode
	}
	writeUpgradeLog(c, model.UpgradeLog{Action: "check", ToVersion: st.Latest, Result: result, Detail: st.Error})
	return api.UpgradeGetEndpoint(c)
}

// requireUpgradeOperator 升级只能由超级管理员在控制台登录会话中操作，不接受授权令牌（API 调用）。
// 不满足时已写好错误响应，返回 false（Fail 写完响应返回 nil，不能用 error 判断）
func requireUpgradeOperator(c echo.Context) (bool, error) {
	v, ok := cache.TokenManager.Get(GetToken(c))
	auth, _ := v.(dto.Authorization)
	if !ok || auth.User == nil {
		return false, Fail(c, 401, "您的登录信息已失效，请重新登录后再试。")
	}
	if !strings.EqualFold(auth.Type, nt.LoginToken) {
		return false, Fail(c, 403, "升级只能在控制台登录后操作，不接受授权令牌")
	}
	if !service.UserService.IsSuperAdmin(auth.User.ID) {
		return false, Fail(c, 403, "只有超级管理员可以升级系统")
	}
	return true, nil
}

// upgradeReady 上传和发起升级的共同前提；不满足时已写好错误响应，返回 false
func upgradeReady(c echo.Context) (upgradeResponse, bool, error) {
	if ok, err := requireUpgradeOperator(c); !ok {
		return upgradeResponse{}, false, err
	}
	resp := upgradeSnapshot()
	switch {
	case !resp.Configured:
		return resp, false, Fail(c, -1, "未配置一键升级（UPDATER_DIR），请按部署手册使用官方 Docker 安装包")
	case resp.Updater == nil || !resp.Updater.Available:
		return resp, false, Fail(c, -1, "升级助手未安装或未运行，请在宿主机执行 sudo ./install.sh updater <安装目录>")
	case resp.Pending || (resp.Job != nil && !resp.Job.Finished()):
		return resp, false, Fail(c, -1, "已有升级任务在进行中")
	}
	return resp, true, nil
}

// UpgradeStartEndpoint POST /upgrade：{source: online|offline, version}
func (api UpgradeApi) UpgradeStartEndpoint(c echo.Context) error {
	var in struct {
		Source  string `json:"source"`
		Version string `json:"version"`
	}
	if err := c.Bind(&in); err != nil {
		return err
	}
	upgradeStartMu.Lock()
	defer upgradeStartMu.Unlock()
	resp, ok, err := upgradeReady(c)
	if !ok {
		return err
	}
	switch in.Source {
	case upgrade.SourceOnline:
		if !resp.Check.UpdateAvailable || resp.Check.Latest != in.Version {
			return Fail(c, -1, "没有可在线升级的新版本，请先检查更新")
		}
		if !resp.Check.DirectUpgrade {
			return Fail(c, -1, "当前版本不能直接升级到 "+in.Version+"，需先升级到 "+resp.Check.MinUpgradeFrom+" 或更高版本")
		}
	case upgrade.SourceOffline:
		if resp.Upload == nil || resp.Upload.Version != in.Version {
			return Fail(c, -1, "请先上传离线升级包")
		}
	default:
		return Fail(c, -1, "source 必须是 online 或 offline")
	}
	if !upgrade.ValidVersion(in.Version) || !release.Newer(in.Version, branding.Release) {
		return Fail(c, -1, "只能升级到比当前更新的版本")
	}
	account, _ := GetCurrentAccount(c)
	req := &upgrade.Request{
		ID: upgrade.NewID(), Source: in.Source, Version: in.Version,
		RequestedBy: account.Username, RequestedAt: time.Now().UTC(),
	}
	if err := upgradeDir().WriteRequest(req); err != nil {
		return err
	}
	notes := resp.Check.Notes
	if in.Source == upgrade.SourceOffline {
		notes = resp.Upload.Notes
	}
	writeUpgradeLog(c, model.UpgradeLog{Action: "start", Source: req.Source, FromVersion: branding.Release, ToVersion: req.Version, Result: "ok",
		Detail: "任务 " + req.ID, JobID: req.ID, Notes: encodeNotes(notes)})
	return api.UpgradeGetEndpoint(c)
}

// UpgradePackageEndpoint POST /upgrade/package：multipart，package 为离线升级包（.tar.gz），signature 为其 .sig。
// 先在这里校验签名、版本和架构，再交给升级助手（它会复制到 root 专属目录后再校验一遍）。
func (api UpgradeApi) UpgradePackageEndpoint(c echo.Context) error {
	r := c.Request()
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		return Fail(c, -1, "请以 multipart/form-data 上传")
	}
	if !upgradeUploadMu.TryLock() {
		return Fail(c, -1, "已有升级包正在上传")
	}
	defer upgradeUploadMu.Unlock()
	if _, ok, err := upgradeReady(c); !ok {
		return err
	}
	d := upgradeDir()
	r.Body = http.MaxBytesReader(c.Response(), r.Body, upgrade.MaxPackageSize+(1<<20))
	mr, err := r.MultipartReader()
	if err != nil {
		return Fail(c, -1, "请求体不是合法的 multipart")
	}
	tmp, err := os.CreateTemp(d.Path(upgrade.InboxDir), ".upload-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		tmp.Close()
		if !keep {
			os.Remove(tmpName)
		}
	}()
	var sig, digest []byte
	var size int64
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Fail(c, -1, "上传中断或超过大小限制")
		}
		switch part.FormName() {
		case "signature":
			sig, err = io.ReadAll(io.LimitReader(part, release.MaxSignatureSize+1))
			if err != nil || len(sig) > release.MaxSignatureSize {
				return Fail(c, -1, "签名文件无效")
			}
		case "package":
			h := sha256.New()
			size, err = io.Copy(io.MultiWriter(tmp, h), part)
			if err != nil {
				return Fail(c, -1, "上传中断或超过大小限制")
			}
			digest = h.Sum(nil)
		}
		part.Close()
	}
	if digest == nil || sig == nil {
		return Fail(c, -1, "需要同时上传升级包（.tar.gz）和签名文件（.tar.gz.sig）")
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	fail := func(msg string) error {
		writeUpgradeLog(c, model.UpgradeLog{Action: "upload", Source: upgrade.SourceOffline, FromVersion: branding.Release, Result: "rejected", Detail: msg})
		return Fail(c, -1, msg)
	}
	if err := upgradeVerifier().VerifyDigest(release.PurposeFile, digest, sig); err != nil {
		return fail("升级包签名校验失败：文件不完整、被修改，或不是官方发布的升级包")
	}
	info, err := upgrade.ScanPackage(tmpName, nil)
	if err != nil {
		return fail("不是有效的 " + branding.Name + " 离线升级包")
	}
	if info.Arch != runtime.GOARCH {
		return fail("升级包是 linux/" + info.Arch + " 的，本机是 linux/" + runtime.GOARCH)
	}
	if !release.Newer(info.Version, branding.Release) {
		return fail("只能升级到比当前更新的版本（升级包是 " + info.Version + "）")
	}
	if err := os.Rename(tmpName, d.Path(upgrade.PackageFile)); err != nil {
		return err
	}
	keep = true
	if err := upgrade.WriteFileAtomic(d.Path(upgrade.SigFile), sig, 0o600); err != nil {
		return err
	}
	account, _ := GetCurrentAccount(c)
	meta, _ := json.Marshal(uploadInfo{Version: info.Version, Arch: info.Arch, Size: size, UploadedAt: time.Now().UTC(), UploadedBy: account.Username, Notes: info.Notes})
	if err := upgrade.WriteFileAtomic(d.Path(upgrade.UploadInfo), meta, 0o600); err != nil {
		return err
	}
	writeUpgradeLog(c, model.UpgradeLog{Action: "upload", Source: upgrade.SourceOffline, FromVersion: branding.Release, ToVersion: info.Version, Result: "ok"})
	return api.UpgradeGetEndpoint(c)
}

// UpgradePackageDeleteEndpoint DELETE /upgrade/package：删除已上传、尚未使用的离线包
func (api UpgradeApi) UpgradePackageDeleteEndpoint(c echo.Context) error {
	if ok, err := requireUpgradeOperator(c); !ok {
		return err
	}
	resp := upgradeSnapshot()
	if !resp.Configured {
		return Fail(c, -1, "未配置一键升级（UPDATER_DIR）")
	}
	if resp.Pending || (resp.Job != nil && !resp.Job.Finished()) {
		return Fail(c, -1, "已有升级任务在进行中")
	}
	for _, p := range []string{upgrade.PackageFile, upgrade.SigFile, upgrade.UploadInfo} {
		os.Remove(upgradeDir().Path(p))
	}
	return api.UpgradeGetEndpoint(c)
}

func writeUpgradeLog(c echo.Context, l model.UpgradeLog) {
	if account, ok := GetCurrentAccount(c); ok && l.Username == "" {
		l.Username = account.Username
	}
	if l.ClientIP == "" {
		l.ClientIP = c.RealIP()
	}
	saveUpgradeLog(c.Request().Context(), l)
}

func saveUpgradeLog(ctx context.Context, l model.UpgradeLog) {
	l.ID = utils.UUID()
	l.Created = common.NowJsonTime()
	if err := repository.UpgradeLogRepository.Create(ctx, &l); err != nil {
		log.Error("写升级审计记录失败", log.NamedError("err", err))
	}
	log.Info("升级审计", log.String("action", l.Action), log.String("source", l.Source), log.String("from", l.FromVersion),
		log.String("to", l.ToVersion), log.String("result", l.Result), log.String("user", l.Username), log.String("ip", l.ClientIP))
}

// runUpgradeAudit 升级助手不连数据库：服务端把每个结束的任务补记一次（通常是新版本启动后记下自己的升级结果）
func runUpgradeAudit(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		auditUpgradeResult(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func auditUpgradeResult(ctx context.Context) {
	d := upgradeDir()
	st, err := d.ReadStatus()
	if err != nil || st == nil || st.Job == nil || !st.Job.Finished() || d.Audited() == st.Job.ID {
		return
	}
	j := st.Job
	detail := "任务 " + j.ID
	if j.Backup != "" {
		detail += "，备份 backups/" + j.Backup
	}
	if j.Error != "" {
		detail += "：" + j.Error
	}
	// 说明在发起时就存下：失败或回滚后仍在旧版本，程序里没有新版本的说明
	start, err := repository.UpgradeLogRepository.FindStart(ctx, j.ID)
	if err != nil {
		log.Warn("读取升级发起记录失败", log.NamedError("err", err))
	}
	saveUpgradeLog(ctx, model.UpgradeLog{Action: "result", Source: j.Source, FromVersion: j.From, ToVersion: j.To, Result: j.State, Detail: detail,
		Username: j.RequestedBy, JobID: j.ID, Notes: start.Notes})
	if err := d.SetAudited(j.ID); err != nil {
		log.Warn("记录已审计的升级任务失败", log.NamedError("err", err))
	}
}

// Healthz GET /healthz：升级助手用响应头里的版本号区分新旧版本（连续 3 次成功才算升级完成）
func Healthz(c echo.Context) error {
	c.Response().Header().Set(upgrade.VersionHeader, branding.Release)
	c.Response().Header().Set("Cache-Control", "no-store")
	return c.String(http.StatusOK, "ok")
}
