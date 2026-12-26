// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package upgrade

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"next-terminal/server/release"
)

// Names fixed by deploy/docker-compose.yml and the Dockerfile.
const (
	ServerImage   = "bastion"
	ServerService = "bastion"
	// SQLiteFile is the database on the host, relative to the install
	// directory (./data is mounted at /usr/local/next-terminal/data). The
	// one-click upgrade supports only this database: MySQL installs upgrade
	// by hand after their own backup.
	SQLiteFile = "data/sqlite/next-terminal.db"
	// DeployDirInImage holds docker-compose.yml, .env.example and the
	// updater binary of that release (see Dockerfile).
	DeployDirInImage = "/usr/local/share/bastion/deploy"
	UpdaterBinary    = "bastion-updater"
	backupPrefix     = "upgrade-"
)

// Keys in <install>/.env.
const (
	VersionEnv   = "BASTION_VERSION"
	PortEnv      = "BASTION_PORT"
	UpdateURLEnv = "UPDATE_URL"
	// TLSCertEnv 非空表示服务启用了 HTTPS（install.sh 生成自签证书时写入）
	TLSCertEnv  = "BASTION_TLS_CERT"
	DefaultPort = "8088"
)

// sqliteSidecars are the files SQLite may keep next to the database.
var sqliteSidecars = []string{"", "-wal", "-shm"}

// Commander runs external commands (docker). Tests substitute a fake.
type Commander interface {
	Run(ctx context.Context, dir string, stdin io.Reader, stdout io.Writer, name string, args ...string) error
}

// ExecCommander runs commands with os/exec; a failure includes the tail of
// stderr.
type ExecCommander struct{}

func (ExecCommander) Run(ctx context.Context, dir string, stdin io.Reader, stdout io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir, cmd.Stdin, cmd.Stdout = dir, stdin, stdout
	var stderr tailBuffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
		}
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, msg)
	}
	return nil
}

// tailBuffer keeps the last 2 KB written.
type tailBuffer struct{ b []byte }

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 2048 {
		t.b = t.b[len(t.b)-2048:]
	}
	return len(p), nil
}
func (t *tailBuffer) String() string { return string(t.b) }

// Runner executes upgrade jobs on the Bastion host.
type Runner struct {
	InstallDir string // holds .env, docker-compose.yml and data/
	Arch       string // linux architecture of this host (runtime.GOARCH)
	Version    string // updater version, reported in status.json
	Verifier   *release.Verifier
	HTTP       *http.Client
	Cmd        Commander
	// Health probes the server; nil uses GET http://127.0.0.1:<port>/healthz.
	Health        func(ctx context.Context) (status int, version string, err error)
	HealthTimeout time.Duration // default 5 minutes
	KeepBackups   int           // upgrade backups kept (default 3)
	// ExePath is the running updater binary, replaced by the release's
	// updater after a successful upgrade ("" disables self-update).
	ExePath string
	Now     func() time.Time
	// Poll is the health probe interval (default 2s).
	Poll time.Duration

	mu     sync.Mutex
	status Status
	// Restart is set when the updater binary was replaced and should exit
	// so systemd starts the new one.
	Restart bool
}

// Shared is the directory shared with the server container.
func (r *Runner) Shared() Dir { return Dir(filepath.Join(r.InstallDir, "updater")) }

func (r *Runner) workDir() string   { return filepath.Join(r.InstallDir, ".upgrade") }
func (r *Runner) backupDir() string { return filepath.Join(r.InstallDir, "backups") }

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) cmd() Commander {
	if r.Cmd == nil {
		return ExecCommander{}
	}
	return r.Cmd
}

func (r *Runner) verifier() *release.Verifier {
	if r.Verifier == nil {
		return release.DefaultVerifier()
	}
	return r.Verifier
}

// Prepare creates the shared layout. spoolOwner (uid/gid of the server
// container user) gets the spool; -1 skips chown (tests, non-Linux).
func (r *Runner) Prepare(spoolOwner int) error {
	d := r.Shared()
	if err := os.MkdirAll(string(d), 0o755); err != nil {
		return err
	}
	for _, p := range []string{d.Path(SpoolDir), d.Path(InboxDir)} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			return err
		}
		if spoolOwner >= 0 {
			if err := os.Chown(p, spoolOwner, spoolOwner); err != nil {
				return err
			}
		}
	}
	for _, p := range []string{r.workDir(), r.backupDir()} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// Load reads status.json and marks a job left running by a previous
// process as interrupted.
func (r *Runner) Load() {
	st, err := r.Shared().ReadStatus()
	if err != nil {
		slog.Warn("status.json unreadable; starting fresh", "err", err)
	}
	r.mu.Lock()
	if st != nil {
		r.status = *st
	}
	if j := r.status.Job; j != nil && j.State == StateRunning {
		now := r.now()
		j.State, j.FinishedAt = StateInterrupted, &now
		j.Error = "升级助手在升级过程中被中断（主机重启或服务被停止），请按部署手册（docs/DEPLOY.md）“手动恢复”一节检查版本与数据"
		for i := range j.Steps {
			if j.Steps[i].State == StepActive {
				j.Steps[i].State = StepFailed
			}
		}
	}
	r.mu.Unlock()
	r.Heartbeat()
}

// Heartbeat rewrites status.json with a fresh timestamp.
func (r *Runner) Heartbeat() { r.update(func(*Status) {}) }

// Status returns a copy of the current status.
func (r *Runner) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.status
	if st.Job != nil {
		j := *st.Job
		j.Steps = append([]Step(nil), j.Steps...)
		st.Job = &j
	}
	return st
}

func (r *Runner) update(fn func(*Status)) {
	r.mu.Lock()
	fn(&r.status)
	r.status.UpdaterVersion = r.Version
	r.status.HeartbeatAt = r.now().UTC()
	st := r.status
	err := r.Shared().WriteStatus(&st)
	r.mu.Unlock()
	if err != nil {
		slog.Warn("write status.json", "err", err)
	}
}

// failure is an error with a user-facing message (shown in the console).
type failure struct {
	msg string
	err error
}

func (f *failure) Error() string {
	if f.err == nil {
		return f.msg
	}
	return f.msg + ": " + f.err.Error()
}
func (f *failure) Unwrap() error { return f.err }

func fail(err error, format string, args ...any) error {
	return &failure{msg: fmt.Sprintf(format, args...), err: err}
}

// job holds per-run state.
type job struct {
	req      *Request
	env      []byte // .env as found
	envMode  os.FileMode
	compose  []byte // docker-compose.yml as found
	from     string
	work     string
	manifest *release.Manifest
	base     *url.URL
	fetch    []release.Artifact
	images   []string          // tarballs to docker load
	expectID map[string]string // image ref -> image identity (online, see release.RootFSDigest)
	deploy   string            // deploy files extracted from the new image
	backup   string            // backup path
	switched bool
}

// Execute runs one upgrade request to completion and returns the final job.
func (r *Runner) Execute(ctx context.Context, req *Request) Job {
	start := r.now().UTC()
	steps := []Step{}
	for _, k := range []string{StepVerify, StepDownload, StepLoad, StepBackup, StepSwitch, StepHealth} {
		steps = append(steps, Step{Key: k, State: StepPending})
	}
	r.update(func(st *Status) {
		st.Job = &Job{
			ID: req.ID, Source: req.Source, To: req.Version, RequestedBy: req.RequestedBy,
			State: StateRunning, Steps: steps, StartedAt: start,
		}
	})
	slog.Info("upgrade started", "id", req.ID, "source", req.Source, "to", req.Version, "by", req.RequestedBy)

	j := &job{req: req, work: r.workDir()}
	err := r.run(ctx, j)
	state := StateSucceeded
	if err != nil {
		state = StateFailed
		slog.Error("upgrade failed", "id", req.ID, "err", err)
		if j.switched {
			r.update(func(st *Status) {
				st.Job.Steps = append(st.Job.Steps, Step{Key: StepRollback, State: StepPending})
			})
			if rerr := r.rollback(context.WithoutCancel(ctx), j); rerr != nil {
				slog.Error("rollback failed", "id", req.ID, "err", rerr)
				state = StateRollbackFailed
				err = fmt.Errorf("%w；自动回滚也失败了：%v", err, rerr)
			} else {
				state = StateRolledBack
			}
		}
	}
	if state == StateSucceeded {
		r.selfUpdate(j)
		os.Remove(r.Shared().Path(PackageFile))
		os.Remove(r.Shared().Path(SigFile))
		os.Remove(r.Shared().Path(UploadInfo))
	}
	if state == StateSucceeded || state == StateFailed || state == StateRolledBack {
		clearDir(j.work)
	}
	end := r.now().UTC()
	r.update(func(st *Status) {
		st.Job.State, st.Job.FinishedAt = state, &end
		if err != nil {
			st.Job.Error = err.Error()
		}
		for i := range st.Job.Steps {
			if st.Job.Steps[i].State == StepPending {
				st.Job.Steps[i].State = StepSkipped
			}
		}
	})
	slog.Info("upgrade finished", "id", req.ID, "state", state)
	return *r.Status().Job
}

// step runs fn as step key, recording progress in status.json.
func (r *Runner) step(key string, fn func(detail func(string)) error) error {
	t := r.now().UTC()
	r.setStep(key, func(s *Step) { s.State, s.StartedAt, s.Detail = StepActive, &t, "" })
	err := fn(func(d string) { r.setStep(key, func(s *Step) { s.Detail = d }) })
	e := r.now().UTC()
	r.setStep(key, func(s *Step) {
		s.FinishedAt = &e
		s.State = StepDone
		if err != nil {
			s.State = StepFailed
		}
	})
	return err
}

func (r *Runner) skip(key, detail string) {
	r.setStep(key, func(s *Step) { s.State, s.Detail = StepSkipped, detail })
}

func (r *Runner) setStep(key string, fn func(*Step)) {
	r.update(func(st *Status) {
		if st.Job == nil {
			return
		}
		for i := range st.Job.Steps {
			if st.Job.Steps[i].Key == key {
				fn(&st.Job.Steps[i])
			}
		}
	})
}

func (r *Runner) run(ctx context.Context, j *job) error {
	envPath := filepath.Join(r.InstallDir, ".env")
	fi, err := os.Stat(envPath)
	if err != nil {
		return fail(err, "读取安装目录的 .env 失败")
	}
	j.envMode = fi.Mode().Perm()
	if j.env, err = os.ReadFile(envPath); err != nil {
		return fail(err, "读取 .env 失败")
	}
	if j.compose, err = os.ReadFile(filepath.Join(r.InstallDir, "docker-compose.yml")); err != nil {
		return fail(err, "读取 docker-compose.yml 失败")
	}
	j.from = EnvValue(j.env, VersionEnv)
	r.update(func(st *Status) { st.Job.From = j.from })
	if !ValidVersion(j.from) {
		return fail(nil, "当前安装的版本号 %q 不是正式版本，无法一键升级", j.from)
	}
	if !release.Newer(j.req.Version, j.from) {
		return fail(nil, "目标版本 %s 不比当前版本 %s 新，不支持降级或重装", j.req.Version, j.from)
	}
	clearDir(j.work)
	if err := os.MkdirAll(j.work, 0o700); err != nil {
		return err
	}

	if err := r.step(StepVerify, func(detail func(string)) error { return r.verify(ctx, j, detail) }); err != nil {
		return err
	}
	if err := r.step(StepDownload, func(detail func(string)) error { return r.download(ctx, j, detail) }); err != nil {
		return err
	}
	if err := r.step(StepLoad, func(detail func(string)) error { return r.load(ctx, j, detail) }); err != nil {
		return err
	}
	if err := r.step(StepBackup, func(detail func(string)) error { return r.backupDB(ctx, j, detail) }); err != nil {
		return err
	}
	if err := r.step(StepSwitch, func(detail func(string)) error { return r.switchVersion(ctx, j, detail) }); err != nil {
		return err
	}
	return r.step(StepHealth, func(detail func(string)) error {
		return r.waitHealthy(ctx, j.req.Version, true, detail)
	})
}

func (r *Runner) verify(ctx context.Context, j *job, detail func(string)) error {
	switch j.req.Source {
	case SourceOnline:
		raw, set := EnvLookup(j.env, UpdateURLEnv)
		if !set {
			raw = release.DefaultUpdateURL
		}
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return fail(nil, "在线更新已关闭（.env 中 UPDATE_URL 为空），请使用离线升级包")
		}
		base, err := url.Parse(raw)
		if err != nil || (base.Scheme != "https" && base.Scheme != "http") || base.Host == "" {
			return fail(err, "UPDATE_URL 不是有效的 http(s) 地址")
		}
		fctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		m, err := release.FetchManifest(fctx, r.HTTP, r.verifier(), raw, release.UserAgent("updater", r.Version))
		if err != nil {
			return fail(err, "获取或校验版本信息失败")
		}
		if m.Version != j.req.Version {
			return fail(nil, "发布站当前的最新版本是 %s，不是请求的 %s，请重新检查更新", m.Version, j.req.Version)
		}
		if !m.DirectUpgrade(j.from) {
			return fail(nil, "%s 不能直接升级到 %s，需先升级到 %s 或更高版本", j.from, m.Version, m.MinUpgradeFrom)
		}
		imgs := m.Images("linux", r.Arch)
		hasServer := false
		j.expectID = map[string]string{}
		local := map[string]string{}
		for _, a := range imgs {
			if a.Name == ServerImage && a.Tag == m.Version {
				hasServer = true
			}
			j.expectID[a.ImageRef()] = a.RootFS
			if id, err := r.imageRootFS(ctx, a.ImageRef()); err == nil {
				local[a.ImageRef()] = id
			}
		}
		if !hasServer {
			return fail(nil, "版本 %s 没有 linux/%s 的 Bastion 镜像", m.Version, r.Arch)
		}
		j.manifest, j.base = m, base
		j.fetch = release.ImagesToFetch(m, "linux", r.Arch, local)
		detail(fmt.Sprintf("版本信息签名有效：%s，需下载 %d 个镜像", m.Version, len(j.fetch)))
	case SourceOffline:
		d := r.Shared()
		sig, err := readLimited(d.Path(SigFile), release.MaxSignatureSize)
		if err != nil {
			return fail(err, "读取离线升级包签名失败")
		}
		dst := filepath.Join(j.work, "package.tar.gz")
		n, err := CopyVerified(r.verifier(), d.Path(PackageFile), dst, sig, MaxPackageSize)
		if err != nil {
			return fail(err, "离线升级包签名校验失败")
		}
		detail(fmt.Sprintf("离线升级包签名有效（%s）", humanBytes(n)))
	}
	return nil
}

func (r *Runner) download(ctx context.Context, j *job, detail func(string)) error {
	if j.req.Source == SourceOffline {
		pkg := filepath.Join(j.work, "package.tar.gz")
		dst := filepath.Join(j.work, "images.tar.gz")
		f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		info, err := ScanPackage(pkg, f)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fail(err, "解开离线升级包失败")
		}
		if info.Version != j.req.Version {
			return fail(nil, "离线升级包版本是 %s，不是请求的 %s", info.Version, j.req.Version)
		}
		if info.Arch != r.Arch {
			return fail(nil, "离线升级包是 linux/%s 的，本机是 linux/%s", info.Arch, r.Arch)
		}
		os.Remove(pkg)
		j.images = append(j.images, dst)
		detail("已解出镜像（离线包，无需下载）")
		return nil
	}
	if len(j.fetch) == 0 {
		detail("所需镜像本机都已存在，无需下载")
		return nil
	}
	var total int64
	for _, a := range j.fetch {
		total += a.Size
	}
	if err := r.checkSpace(j.work, total*2); err != nil {
		return err
	}
	var skipped []string
	for ref := range j.expectID {
		found := false
		for _, a := range j.fetch {
			if a.ImageRef() == ref {
				found = true
			}
		}
		if !found {
			skipped = append(skipped, ref)
		}
	}
	sort.Strings(skipped)
	var done int64
	for i, a := range j.fetch {
		u, err := release.ResolveURL(j.base, a.URL)
		if err != nil {
			return fail(err, "镜像地址无效")
		}
		dst := filepath.Join(j.work, fmt.Sprintf("image-%d.tar.gz", i))
		f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		pw := &progress{every: time.Second, now: r.now, report: func(n int64) {
			msg := fmt.Sprintf("正在下载 %s：%s / %s", a.ImageRef(), humanBytes(done+n), humanBytes(total))
			if len(skipped) > 0 {
				msg += "（跳过未变化的 " + strings.Join(skipped, "、") + "）"
			}
			detail(msg)
		}}
		dctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
		sum, err := release.Download(dctx, r.HTTP, u, release.UserAgent("updater", r.Version), io.MultiWriter(f, pw), a.Size, a.SHA256)
		cancel()
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fail(err, "下载 %s 失败", a.ImageRef())
		}
		sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		sig, err := release.Fetch(sctx, r.HTTP, u+".sig", release.UserAgent("updater", r.Version), release.MaxSignatureSize)
		cancel()
		if err != nil {
			return fail(err, "下载 %s 的签名失败", a.ImageRef())
		}
		if err := r.verifier().VerifyDigest(release.PurposeFile, sum, sig); err != nil {
			return fail(err, "%s 签名校验失败", a.ImageRef())
		}
		done += a.Size
		j.images = append(j.images, dst)
		r.update(func(st *Status) { st.Job.Downloaded = done })
	}
	msg := fmt.Sprintf("已下载并校验 %d 个镜像，共 %s", len(j.fetch), humanBytes(done))
	if len(skipped) > 0 {
		msg += "；未变化、已跳过：" + strings.Join(skipped, "、")
	}
	detail(msg)
	return nil
}

func (r *Runner) load(ctx context.Context, j *job, detail func(string)) error {
	for _, img := range j.images {
		detail("正在导入镜像…")
		if err := r.docker(ctx, dockerLoadTimeout, io.Discard, "load", "-i", img); err != nil {
			return fail(err, "导入镜像失败")
		}
		os.Remove(img)
	}
	ref := ServerImage + ":" + j.req.Version
	id, err := r.imageID(ctx, ref)
	if err != nil {
		return fail(err, "导入后找不到镜像 %s", ref)
	}
	for want, wantID := range j.expectID {
		got, err := r.imageRootFS(ctx, want)
		if err != nil || !strings.EqualFold(got, wantID) {
			return fail(err, "镜像 %s 的内容与已签名的版本信息不一致", want)
		}
	}
	// Deploy files of the new release, from the (verified) image itself.
	name := "bastion-upgrade-" + j.req.ID
	j.deploy = filepath.Join(j.work, "deploy")
	if err := os.MkdirAll(j.deploy, 0o700); err != nil {
		return err
	}
	_ = r.docker(ctx, dockerTimeout, io.Discard, "rm", "-f", name)
	if err := r.docker(ctx, dockerTimeout, io.Discard, "create", "--name", name, id); err != nil {
		return fail(err, "读取新版本部署文件失败")
	}
	cpErr := r.docker(ctx, dockerTimeout, io.Discard, "cp", name+":"+DeployDirInImage+"/.", j.deploy)
	_ = r.docker(context.WithoutCancel(ctx), dockerTimeout, io.Discard, "rm", "-f", name)
	if cpErr != nil {
		return fail(cpErr, "新版本镜像中没有部署文件，不能一键升级，请使用离线升级包手动升级")
	}
	if _, err := os.Stat(filepath.Join(j.deploy, "docker-compose.yml")); err != nil {
		return fail(err, "新版本镜像中缺少 docker-compose.yml")
	}
	detail("镜像已导入：" + ref)
	return nil
}

// backupDB stops the server (so SQLite is closed and consistent) and copies
// the database files into backups/<name>/. The server stays stopped for the
// switch that follows; on a backup failure the old version is started again.
func (r *Runner) backupDB(ctx context.Context, j *job, detail func(string)) (err error) {
	db := filepath.Join(r.InstallDir, filepath.FromSlash(SQLiteFile))
	if fi, serr := os.Stat(db); serr != nil || !fi.Mode().IsRegular() {
		return fail(serr, "没有找到 SQLite 数据库 %s：一键升级只支持官方安装包的 SQLite 部署，MySQL 部署请自行备份后手动升级", SQLiteFile)
	}
	var size int64
	for _, s := range sqliteSidecars {
		if fi, err := os.Stat(db + s); err == nil {
			size += fi.Size()
		}
	}
	if err := r.checkSpace(r.backupDir(), size); err != nil {
		return err
	}
	if err := os.MkdirAll(r.backupDir(), 0o700); err != nil {
		return err
	}
	detail("正在停止 " + j.from + "…")
	if err := r.compose(ctx, nil, io.Discard, "stop", ServerService); err != nil {
		return fail(err, "停止当前版本失败")
	}
	defer func() {
		if err != nil {
			_ = r.compose(context.WithoutCancel(ctx), nil, io.Discard, "start", ServerService)
		}
	}()
	name := fmt.Sprintf("%s%s-to-%s-%s", backupPrefix, j.from, j.req.Version, r.now().Format("20060102-150405"))
	dir := filepath.Join(r.backupDir(), name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	detail("正在备份数据库（" + humanBytes(size) + "）…")
	var copied int64
	for _, s := range sqliteSidecars {
		n, cerr := copyFile(db+s, filepath.Join(dir, filepath.Base(db)+s))
		if errors.Is(cerr, os.ErrNotExist) && s != "" {
			continue
		}
		if cerr != nil {
			os.RemoveAll(dir)
			return fail(cerr, "数据库备份失败")
		}
		copied += n
	}
	j.backup = dir
	r.update(func(st *Status) { st.Job.Backup = name })
	r.pruneBackups()
	detail(fmt.Sprintf("已备份到 backups/%s（%s）", name, humanBytes(copied)))
	return nil
}

// restoreDB puts the backed-up database files back (the server is stopped).
func (r *Runner) restoreDB(backup string) error {
	db := filepath.Join(r.InstallDir, filepath.FromSlash(SQLiteFile))
	for _, s := range sqliteSidecars {
		if err := os.Remove(db + s); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, s := range sqliteSidecars {
		_, err := copyFile(filepath.Join(backup, filepath.Base(db)+s), db+s)
		if errors.Is(err, os.ErrNotExist) && s != "" {
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// copyFile copies src to dst (replaced if present) and syncs it, keeping
// src's permission bits. Both must be regular files: data/ is writable from
// the server container, and this runs as root on the host, so a symlink
// planted there (e.g. next-terminal.db-wal -> /etc/shadow) must not be
// followed into a backup or written through on restore.
func copyFile(src, dst string) (int64, error) {
	lfi, err := os.Lstat(src)
	if err != nil {
		return 0, err
	}
	if !lfi.Mode().IsRegular() {
		return 0, fmt.Errorf("%s: not a regular file", src)
	}
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return 0, err
	}
	if !os.SameFile(lfi, fi) { // swapped for a link between Lstat and Open
		return 0, fmt.Errorf("%s: changed while opening", src)
	}
	if dfi, err := os.Lstat(dst); err == nil && !dfi.Mode().IsRegular() {
		return 0, fmt.Errorf("%s: not a regular file", dst)
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, fi.Mode().Perm())
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return n, err
}

func (r *Runner) switchVersion(ctx context.Context, j *job, detail func(string)) error {
	rb := filepath.Join(j.work, "rollback")
	if err := os.MkdirAll(rb, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(rb, ".env"), j.env, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(rb, "docker-compose.yml"), j.compose, 0o600); err != nil {
		return err
	}
	compose, err := os.ReadFile(filepath.Join(j.deploy, "docker-compose.yml"))
	if err != nil {
		return err
	}
	j.switched = true // from here on a failure restores the previous files and data
	if !bytes.Equal(compose, j.compose) {
		_ = os.WriteFile(filepath.Join(r.InstallDir, "docker-compose.yml.bak-"+j.from), j.compose, 0o644)
		if err := WriteFileAtomic(filepath.Join(r.InstallDir, "docker-compose.yml"), compose, 0o644); err != nil {
			return fail(err, "写入 docker-compose.yml 失败")
		}
	}
	env := SetEnv(j.env, VersionEnv, j.req.Version)
	if err := WriteFileAtomic(filepath.Join(r.InstallDir, ".env"), env, j.envMode); err != nil {
		return fail(err, "写入 .env 失败")
	}
	detail("正在启动 " + j.req.Version + "…")
	if err := r.compose(ctx, nil, io.Discard, "up", "-d"); err != nil {
		return fail(err, "启动新版本失败")
	}
	detail("已切换到 " + j.req.Version)
	return nil
}

func (r *Runner) rollback(ctx context.Context, j *job) error {
	return r.step(StepRollback, func(detail func(string)) error {
		detail("正在停止新版本…")
		_ = r.compose(ctx, nil, io.Discard, "stop", ServerService)
		if err := WriteFileAtomic(filepath.Join(r.InstallDir, "docker-compose.yml"), j.compose, 0o644); err != nil {
			return fail(err, "恢复 docker-compose.yml 失败")
		}
		if err := WriteFileAtomic(filepath.Join(r.InstallDir, ".env"), j.env, j.envMode); err != nil {
			return fail(err, "恢复 .env 失败")
		}
		if j.backup != "" {
			detail("正在恢复数据库备份…")
			if err := r.restoreDB(j.backup); err != nil {
				return fail(err, "恢复数据库失败，备份在 %s", j.backup)
			}
		}
		detail("正在启动 " + j.from + "…")
		if err := r.compose(ctx, nil, io.Discard, "up", "-d"); err != nil {
			return fail(err, "启动原版本失败")
		}
		if err := r.waitHealthy(ctx, j.from, false, detail); err != nil {
			return err
		}
		detail("已恢复到 " + j.from + "，数据已恢复到升级前的备份")
		return nil
	})
}

// waitHealthy polls /healthz until it answers 200 three times in a row
// (with the expected version when strict; old releases send no header).
func (r *Runner) waitHealthy(ctx context.Context, version string, strict bool, detail func(string)) error {
	timeout := r.HealthTimeout
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	poll := r.Poll
	if poll == 0 {
		poll = 2 * time.Second
	}
	deadline := r.now().Add(timeout)
	ok, last := 0, ""
	detail("等待 " + version + " 就绪（含数据库结构升级）…")
	for {
		code, v, err := r.probe(ctx)
		switch {
		case err != nil:
			ok, last = 0, err.Error()
		case code != http.StatusOK:
			ok, last = 0, fmt.Sprintf("HTTP %d", code)
		case v != version && (strict || v != ""):
			ok, last = 0, fmt.Sprintf("运行的是 %q", v)
		default:
			ok++
		}
		if ok >= 3 {
			detail(version + " 运行正常")
			return nil
		}
		if r.now().After(deadline) {
			return fail(nil, "%s 在 %s 内没有正常启动（最后一次检查：%s）", version, timeout, last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}

func (r *Runner) probe(ctx context.Context) (int, string, error) {
	if r.Health != nil {
		return r.Health(ctx)
	}
	env, _ := os.ReadFile(filepath.Join(r.InstallDir, ".env"))
	port := strings.TrimSpace(EnvValue(env, PortEnv))
	if port == "" {
		port = DefaultPort
	}
	hostPort := "127.0.0.1:" + port
	if strings.Contains(port, ":") { // "127.0.0.1:8088" style binding
		hostPort = port
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	scheme, client := "http", &http.Client{}
	if strings.TrimSpace(EnvValue(env, TLSCertEnv)) != "" {
		// 启用了 HTTPS（通常是安装时生成的自签证书）：探测的是本机自己的服务，只读状态码和版本号，不校验证书
		scheme = "https"
		client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec G402
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+hostPort+"/healthz", nil)
	if err != nil {
		return 0, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get(VersionHeader), nil
}

// Per-command limits, so a hung docker daemon or registry cannot wedge an
// upgrade (or the rollback after it) forever; the caller's context only ends
// on cancellation, never on time.
const (
	dockerLoadTimeout = 10 * time.Minute
	composeUpTimeout  = 5 * time.Minute
	dockerTimeout     = 2 * time.Minute
)

// docker runs `docker args...` in the install directory, bounded by timeout.
func (r *Runner) docker(ctx context.Context, timeout time.Duration, stdout io.Writer, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return r.cmd().Run(ctx, r.InstallDir, nil, stdout, "docker", args...)
}

func (r *Runner) compose(ctx context.Context, stdin io.Reader, stdout io.Writer, args ...string) error {
	timeout := dockerTimeout
	if len(args) > 0 && args[0] == "up" {
		timeout = composeUpTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return r.cmd().Run(ctx, r.InstallDir, stdin, stdout, "docker", append([]string{"compose"}, args...)...)
}

func (r *Runner) imageID(ctx context.Context, ref string) (string, error) {
	var out bytes.Buffer
	if err := r.docker(ctx, dockerTimeout, &out, "image", "inspect", "--format", "{{.Id}}", ref); err != nil {
		return "", err
	}
	return strings.TrimSpace(out.String()), nil
}

// imageRootFS returns the store-independent identity of a local image
// (release.RootFSDigest of its layer diff IDs).
func (r *Runner) imageRootFS(ctx context.Context, ref string) (string, error) {
	var out bytes.Buffer
	if err := r.docker(ctx, dockerTimeout, &out, "image", "inspect", "--format",
		"{{range .RootFS.Layers}}{{println .}}{{end}}", ref); err != nil {
		return "", err
	}
	return release.RootFSFromInspect(out.String())
}

func (r *Runner) checkSpace(dir string, need int64) error {
	free, ok := freeBytes(dir)
	if !ok {
		return nil
	}
	const reserve = 1 << 30
	if need < 0 {
		need = 0
	}
	if free < uint64(need)+reserve {
		return fail(nil, "%s 所在磁盘剩余 %s，至少需要 %s", dir, humanBytes(int64(free)), humanBytes(need+reserve))
	}
	return nil
}

// pruneBackups keeps the newest KeepBackups upgrade backups (one directory each).
func (r *Runner) pruneBackups() {
	keep := r.KeepBackups
	if keep <= 0 {
		keep = 3
	}
	entries, err := os.ReadDir(r.backupDir())
	if err != nil {
		return
	}
	type f struct {
		name string
		mod  time.Time
	}
	var files []f
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), backupPrefix) {
			if fi, err := e.Info(); err == nil {
				files = append(files, f{e.Name(), fi.ModTime()})
			}
		}
	}
	sort.Slice(files, func(a, b int) bool { return files[a].mod.After(files[b].mod) })
	for i := keep; i < len(files); i++ {
		os.RemoveAll(filepath.Join(r.backupDir(), files[i].name))
	}
}

// selfUpdate replaces the updater binary with the one shipped in the new
// release (it came from the signature-verified image).
func (r *Runner) selfUpdate(j *job) {
	if r.ExePath == "" || j.deploy == "" {
		return
	}
	nb, err := os.ReadFile(filepath.Join(j.deploy, UpdaterBinary))
	if err != nil {
		return
	}
	cur, _ := os.ReadFile(r.ExePath)
	if bytes.Equal(nb, cur) {
		return
	}
	tmp := r.ExePath + ".new"
	if err := os.WriteFile(tmp, nb, 0o755); err != nil {
		slog.Warn("self-update: write", "err", err)
		return
	}
	if err := os.Rename(tmp, r.ExePath); err != nil {
		os.Remove(tmp)
		slog.Warn("self-update: rename", "err", err)
		return
	}
	slog.Info("updater binary replaced; restarting")
	r.Restart = true
}

func clearDir(dir string) {
	if dir != "" {
		_ = os.RemoveAll(dir)
	}
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// progress reports bytes written at most once per interval.
type progress struct {
	n      int64
	last   time.Time
	every  time.Duration
	now    func() time.Time
	report func(int64)
}

func (p *progress) Write(b []byte) (int, error) {
	p.n += int64(len(b))
	if t := p.now(); t.Sub(p.last) >= p.every {
		p.last = t
		p.report(p.n)
	}
	return len(b), nil
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
