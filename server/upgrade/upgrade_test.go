// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package upgrade

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"next-terminal/server/release"
)

// fakeDocker simulates the docker CLI against an install directory. An
// "image tarball" is text: one "ref id" pair per line.
type fakeDocker struct {
	mu       sync.Mutex
	dir      string
	images   map[string]string // ref -> id
	byID     map[string]string // id -> ref
	running  string            // version of the running server ("" = stopped)
	calls    []string
	failUp   string // version whose `up -d` fails
	noDeploy bool   // image has no deploy files
}

func newFakeDocker(dir string) *fakeDocker {
	return &fakeDocker{dir: dir, images: map[string]string{}, byID: map[string]string{}}
}

func (f *fakeDocker) addImage(ref, id string) {
	f.images[ref] = id
	f.byID[id] = ref
}

func (f *fakeDocker) envVersion() string {
	b, _ := os.ReadFile(filepath.Join(f.dir, ".env"))
	return EnvValue(b, "BASTION_VERSION")
}

func (f *fakeDocker) Run(ctx context.Context, dir string, stdin io.Reader, stdout io.Writer, name string, args ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := strings.Join(args, " ")
	f.calls = append(f.calls, line)
	switch {
	case strings.HasPrefix(line, "image inspect"):
		ref := args[len(args)-1]
		id, ok := f.images[ref]
		if !ok {
			return errors.New("no such image")
		}
		// A fake image has one layer whose diff ID is its ID.
		fmt.Fprintln(stdout, id)
	case strings.HasPrefix(line, "load -i "):
		b, err := os.ReadFile(args[2])
		if err != nil {
			return err
		}
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return err
		}
		txt, _ := io.ReadAll(zr)
		for _, l := range strings.Split(strings.TrimSpace(string(txt)), "\n") {
			ref, id, _ := strings.Cut(l, " ")
			f.addImage(ref, id)
		}
	case strings.HasPrefix(line, "create "), strings.HasPrefix(line, "rm -f"):
	case strings.HasPrefix(line, "cp "):
		if f.noDeploy {
			return errors.New("no such path")
		}
		dst := args[len(args)-1]
		// The container was created from the newest loaded server image.
		var ver string
		for ref := range f.images {
			if v, ok := strings.CutPrefix(ref, ServerImage+":"); ok && release.Newer(v, ver) {
				ver = v
			}
		}
		_ = os.WriteFile(filepath.Join(dst, "docker-compose.yml"), []byte("compose "+ver+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dst, UpdaterBinary), []byte("updater "+ver), 0o755)
	case line == "compose up -d":
		v := f.envVersion()
		if v == f.failUp {
			return errors.New("container failed to start")
		}
		if f.running != "" && f.running != v {
			return errors.New("server still running while switching versions")
		}
		// The server migrates the database to its schema on start.
		f.writeDB("DB-" + v)
		f.running = v
	case line == "compose start bastion":
		f.running = f.envVersion()
	case line == "compose stop bastion":
		f.running = ""
	default:
		return fmt.Errorf("unexpected docker %s", line)
	}
	return nil
}

func (f *fakeDocker) dbPath() string { return filepath.Join(f.dir, filepath.FromSlash(SQLiteFile)) }

func (f *fakeDocker) writeDB(content string) {
	_ = os.MkdirAll(filepath.Dir(f.dbPath()), 0o755)
	_ = os.WriteFile(f.dbPath(), []byte(content), 0o644)
}

func (f *fakeDocker) readDB() string {
	b, _ := os.ReadFile(f.dbPath())
	return string(b)
}

func (f *fakeDocker) called(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

type keypair struct {
	priv ed25519.PrivateKey
	v    *release.Verifier
}

func newKeypair(t *testing.T) keypair {
	t.Helper()
	pub, privPEM, err := release.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := release.ParsePrivateKey(privPEM)
	if err != nil {
		t.Fatal(err)
	}
	v, err := release.NewVerifier(pub)
	if err != nil {
		t.Fatal(err)
	}
	return keypair{priv, v}
}

func (k keypair) sign(b []byte, purpose string) []byte {
	d := sha256.Sum256(b)
	return release.SignDigest(k.priv, purpose, d[:])
}

func gz(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

const (
	pgRef = "bastion-guacd:1.5.3"
	pgID  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	oldID = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	newID = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
)

// setup creates an install dir at version 1.2.0 with the old images loaded.
func setup(t *testing.T) (*Runner, *fakeDocker, string) {
	t.Helper()
	dir := t.TempDir()
	env := "LICENSE_SERVER=https://lic.example\nBASTION_PORT=8088\nBASTION_VERSION=1.2.0\nCOMPOSE_PROJECT_NAME=bastion\n"
	os.WriteFile(filepath.Join(dir, ".env"), []byte(env), 0o600)
	os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte("compose 1.2.0\n"), 0o644)
	fd := newFakeDocker(dir)
	fd.addImage(pgRef, pgID)
	fd.addImage(ServerImage+":1.2.0", oldID)
	fd.running = "1.2.0"
	fd.writeDB("DB-1.2.0")
	os.WriteFile(fd.dbPath()+"-wal", []byte("WAL-1.2.0"), 0o644)
	exe := filepath.Join(dir, "bin-updater")
	os.WriteFile(exe, []byte("updater 1.2.0"), 0o755)
	clock := time.Date(2026, 11, 9, 10, 0, 0, 0, time.UTC)
	var cmu sync.Mutex
	r := &Runner{
		InstallDir: dir, Arch: "amd64", Version: "1.2.0", Cmd: fd, ExePath: exe,
		Poll: time.Millisecond, HealthTimeout: 50 * time.Millisecond,
		Now: func() time.Time {
			cmu.Lock()
			defer cmu.Unlock()
			clock = clock.Add(10 * time.Millisecond)
			return clock
		},
		Health: func(context.Context) (int, string, error) {
			fd.mu.Lock()
			defer fd.mu.Unlock()
			if fd.running == "" {
				return 0, "", errors.New("connection refused")
			}
			return 200, fd.running, nil
		},
	}
	if err := r.Prepare(-1); err != nil {
		t.Fatal(err)
	}
	return r, fd, dir
}

// releaseSite serves a signed manifest for 1.3.0 with the server image and
// the (unchanged) guacd image.
type releaseSite struct {
	*httptest.Server
	hits     map[string]int
	mu       sync.Mutex
	badImage bool
}

func newReleaseSite(t *testing.T, k keypair) *releaseSite {
	t.Helper()
	srvImg := gz(t, []byte(ServerImage+":1.3.0 "+newID+"\n"))
	pgImg := gz(t, []byte(pgRef+" "+pgID+"\n"))
	hexsum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	m := release.Manifest{
		Schema: 1, Product: release.Product, Version: "1.3.0", PublishedAt: time.Now().UTC(),
		Packages: []release.Artifact{
			{Kind: "image", OS: "linux", Arch: "amd64", URL: "1.3.0/server.image.tar.gz", Size: int64(len(srvImg)), SHA256: hexsum(srvImg), Name: ServerImage, Tag: "1.3.0", RootFS: release.RootFSDigest([]string{newID})},
			{Kind: "image", OS: "linux", Arch: "amd64", URL: "images/pg.image.tar.gz", Size: int64(len(pgImg)), SHA256: hexsum(pgImg), Name: "bastion-guacd", Tag: "1.5.3", RootFS: release.RootFSDigest([]string{pgID})},
		},
	}
	mb, _ := json.Marshal(m)
	files := map[string][]byte{
		"/releases/latest.json":                   mb,
		"/releases/latest.json.sig":               k.sign(mb, release.PurposeManifest),
		"/releases/1.3.0/server.image.tar.gz":     srvImg,
		"/releases/1.3.0/server.image.tar.gz.sig": k.sign(srvImg, release.PurposeFile),
		"/releases/images/pg.image.tar.gz":        pgImg,
		"/releases/images/pg.image.tar.gz.sig":    k.sign(pgImg, release.PurposeFile),
	}
	s := &releaseSite{hits: map[string]int{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits[r.URL.Path]++
		bad := s.badImage
		s.mu.Unlock()
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if bad && strings.HasSuffix(r.URL.Path, "server.image.tar.gz.sig") {
			b = k.sign([]byte("something else"), release.PurposeFile)
		}
		w.Write(b)
	}))
	t.Cleanup(s.Close)
	return s
}

func useSite(t *testing.T, r *Runner, site *releaseSite) {
	envPath := filepath.Join(r.InstallDir, ".env")
	b, _ := os.ReadFile(envPath)
	os.WriteFile(envPath, SetEnv(b, "UPDATE_URL", site.URL+"/releases/latest.json"), 0o600)
}

func req(source, version string) *Request {
	return &Request{ID: NewID(), Source: source, Version: version, RequestedBy: "admin", RequestedAt: time.Now()}
}

func stepState(j Job, key string) string {
	for _, s := range j.Steps {
		if s.Key == key {
			return s.State
		}
	}
	return ""
}

func TestOnlineUpgradeSkipsUnchangedGuacd(t *testing.T) {
	k := newKeypair(t)
	r, fd, dir := setup(t)
	r.Verifier = k.v
	site := newReleaseSite(t, k)
	useSite(t, r, site)

	j := r.Execute(context.Background(), req(SourceOnline, "1.3.0"))
	if j.State != StateSucceeded {
		t.Fatalf("state %s: %s", j.State, j.Error)
	}
	if site.hits["/releases/images/pg.image.tar.gz"] != 0 {
		t.Error("unchanged guacd image was downloaded")
	}
	if site.hits["/releases/1.3.0/server.image.tar.gz"] != 1 {
		t.Error("server image not downloaded")
	}
	if j.From != "1.2.0" || j.To != "1.3.0" || j.Downloaded == 0 {
		t.Errorf("job = %+v", j)
	}
	env, _ := os.ReadFile(filepath.Join(dir, ".env"))
	if EnvValue(env, "BASTION_VERSION") != "1.3.0" || EnvValue(env, "LICENSE_SERVER") != "https://lic.example" {
		t.Errorf(".env = %s", env)
	}
	compose, _ := os.ReadFile(filepath.Join(dir, "docker-compose.yml"))
	if string(compose) != "compose 1.3.0\n" {
		t.Errorf("compose = %q", compose)
	}
	if _, err := os.Stat(filepath.Join(dir, "docker-compose.yml.bak-1.2.0")); err != nil {
		t.Error("old compose not kept")
	}
	dump, _ := os.ReadFile(filepath.Join(dir, "backups", j.Backup, "next-terminal.db"))
	wal, _ := os.ReadFile(filepath.Join(dir, "backups", j.Backup, "next-terminal.db-wal"))
	if string(dump) != "DB-1.2.0" || string(wal) != "WAL-1.2.0" || fd.readDB() != "DB-1.3.0" {
		t.Errorf("backup = %q (%s)", dump, j.Backup)
	}
	if fd.running != "1.3.0" {
		t.Errorf("running %q", fd.running)
	}
	exe, _ := os.ReadFile(r.ExePath)
	if string(exe) != "updater 1.3.0" || !r.Restart {
		t.Errorf("updater not self-updated: %q restart=%v", exe, r.Restart)
	}
	if _, err := os.Stat(filepath.Join(dir, ".upgrade")); !os.IsNotExist(err) {
		t.Error("work dir not cleaned")
	}
	st, _ := r.Shared().ReadStatus()
	if st == nil || st.Job == nil || st.Job.State != StateSucceeded {
		t.Fatalf("status.json = %+v", st)
	}
	for _, s := range st.Job.Steps {
		if s.State != StepDone {
			t.Errorf("step %s = %s", s.Key, s.State)
		}
	}
}

func TestOnlineUpgradeRollsBackWhenUnhealthy(t *testing.T) {
	k := newKeypair(t)
	r, fd, dir := setup(t)
	r.Verifier = k.v
	useSite(t, r, newReleaseSite(t, k))
	health := r.Health
	r.Health = func(ctx context.Context) (int, string, error) {
		code, v, err := health(ctx)
		if v == "1.3.0" {
			return 500, v, nil // new version starts but never becomes healthy
		}
		return code, v, err
	}
	envBefore, _ := os.ReadFile(filepath.Join(dir, ".env"))

	j := r.Execute(context.Background(), req(SourceOnline, "1.3.0"))
	if j.State != StateRolledBack {
		t.Fatalf("state %s: %s", j.State, j.Error)
	}
	if stepState(j, StepHealth) != StepFailed || stepState(j, StepRollback) != StepDone {
		t.Errorf("steps = %+v", j.Steps)
	}
	envAfter, _ := os.ReadFile(filepath.Join(dir, ".env"))
	if !bytes.Equal(envBefore, envAfter) {
		t.Errorf(".env not restored: %s", envAfter)
	}
	compose, _ := os.ReadFile(filepath.Join(dir, "docker-compose.yml"))
	if string(compose) != "compose 1.2.0\n" {
		t.Errorf("compose not restored: %q", compose)
	}
	if fd.readDB() != "DB-1.2.0" {
		t.Errorf("database after rollback = %q", fd.readDB())
	}
	if wal, _ := os.ReadFile(fd.dbPath() + "-wal"); string(wal) != "WAL-1.2.0" {
		t.Errorf("wal after rollback = %q", wal)
	}
	if fd.running != "1.2.0" {
		t.Errorf("running %q", fd.running)
	}
	if r.Restart {
		t.Error("updater must not self-update after a failed upgrade")
	}
	if !strings.Contains(j.Error, "没有正常启动") {
		t.Errorf("error = %q", j.Error)
	}
}

func TestOnlineUpgradeRejectsBadImageSignature(t *testing.T) {
	k := newKeypair(t)
	r, fd, dir := setup(t)
	r.Verifier = k.v
	site := newReleaseSite(t, k)
	site.badImage = true
	useSite(t, r, site)

	j := r.Execute(context.Background(), req(SourceOnline, "1.3.0"))
	if j.State != StateFailed || stepState(j, StepDownload) != StepFailed {
		t.Fatalf("state %s steps %+v", j.State, j.Steps)
	}
	if fd.called("load") || fd.called("compose up") || fd.called("compose stop") {
		t.Errorf("acted on an unverified image: %v", fd.calls)
	}
	env, _ := os.ReadFile(filepath.Join(dir, ".env"))
	if EnvValue(env, "BASTION_VERSION") != "1.2.0" {
		t.Error("version changed")
	}
}

func TestOnlineUpgradeRejectsVersionMismatchAndDowngrade(t *testing.T) {
	k := newKeypair(t)
	r, fd, _ := setup(t)
	r.Verifier = k.v
	useSite(t, r, newReleaseSite(t, k))

	if j := r.Execute(context.Background(), req(SourceOnline, "1.4.0")); j.State != StateFailed || !strings.Contains(j.Error, "1.3.0") {
		t.Errorf("mismatch: %s %s", j.State, j.Error)
	}
	if j := r.Execute(context.Background(), req(SourceOnline, "1.1.0")); j.State != StateFailed || !strings.Contains(j.Error, "降级") {
		t.Errorf("downgrade: %s %s", j.State, j.Error)
	}
	if fd.called("load") {
		t.Error("loaded images")
	}
}

func TestUpgradeFailsCleanlyWithoutDeployFiles(t *testing.T) {
	k := newKeypair(t)
	r, fd, _ := setup(t)
	r.Verifier = k.v
	fd.noDeploy = true
	useSite(t, r, newReleaseSite(t, k))
	j := r.Execute(context.Background(), req(SourceOnline, "1.3.0"))
	if j.State != StateFailed || stepState(j, StepLoad) != StepFailed || fd.called("compose up") {
		t.Fatalf("state %s steps %+v", j.State, j.Steps)
	}
}

func TestRollbackWhenNewVersionDoesNotStart(t *testing.T) {
	k := newKeypair(t)
	r, fd, _ := setup(t)
	r.Verifier = k.v
	fd.failUp = "1.3.0"
	useSite(t, r, newReleaseSite(t, k))
	j := r.Execute(context.Background(), req(SourceOnline, "1.3.0"))
	if j.State != StateRolledBack || stepState(j, StepSwitch) != StepFailed || fd.running != "1.2.0" {
		t.Fatalf("state %s running %q steps %+v", j.State, fd.running, j.Steps)
	}
}

// offlinePackage builds bastion-<v>-linux-<arch>.tar.gz.
func offlinePackage(t *testing.T, version, arch string, images []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	top := "bastion-" + version + "-linux-" + arch
	add := func(name string, b []byte) {
		tw.WriteHeader(&tar.Header{Name: top + "/" + name, Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg})
		tw.Write(b)
	}
	tw.WriteHeader(&tar.Header{Name: top + "/", Mode: 0o755, Typeflag: tar.TypeDir})
	add("docker-compose.yml", []byte("compose\n"))
	add(".env.example", []byte("POSTGRES_PASSWORD=change-me\nBASTION_VERSION="+version+"\n"))
	add("images.tar.gz", images)
	add("install.sh", []byte("#!/bin/sh\n"))
	add(release.NotesFile, []byte(`[{"version":"`+version+`","notes_zh":"说明","notes_en":"notes"}]`))
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

func placePackage(t *testing.T, r *Runner, pkg, sig []byte) {
	t.Helper()
	d := r.Shared()
	os.WriteFile(d.Path(PackageFile), pkg, 0o600)
	os.WriteFile(d.Path(SigFile), sig, 0o600)
}

func TestOfflineUpgrade(t *testing.T) {
	k := newKeypair(t)
	r, fd, dir := setup(t)
	r.Verifier = k.v
	images := gz(t, []byte(ServerImage+":1.3.0 "+newID+"\n"+pgRef+" "+pgID+"\n"))
	pkg := offlinePackage(t, "1.3.0", "amd64", images)
	placePackage(t, r, pkg, k.sign(pkg, release.PurposeFile))

	info, err := ScanPackage(r.Shared().Path(PackageFile), nil)
	if err != nil || info.Version != "1.3.0" || info.Arch != "amd64" {
		t.Fatalf("ScanPackage = %+v, %v", info, err)
	}

	j := r.Execute(context.Background(), req(SourceOffline, "1.3.0"))
	if j.State != StateSucceeded {
		t.Fatalf("state %s: %s", j.State, j.Error)
	}
	if fd.running != "1.3.0" || j.Downloaded != 0 {
		t.Errorf("running %q downloaded %d", fd.running, j.Downloaded)
	}
	if _, err := os.Stat(r.Shared().Path(PackageFile)); !os.IsNotExist(err) {
		t.Error("uploaded package not removed after success")
	}
	env, _ := os.ReadFile(filepath.Join(dir, ".env"))
	if EnvValue(env, "BASTION_VERSION") != "1.3.0" {
		t.Error("version not switched")
	}
}

func TestOfflineUpgradeRejectsTamperedOrForeignPackage(t *testing.T) {
	k := newKeypair(t)
	r, fd, _ := setup(t)
	r.Verifier = k.v
	images := gz(t, []byte(ServerImage+":1.3.0 "+newID+"\n"))

	pkg := offlinePackage(t, "1.3.0", "amd64", images)
	sig := k.sign(pkg, release.PurposeFile)
	pkg[len(pkg)/2] ^= 0xff
	placePackage(t, r, pkg, sig)
	if j := r.Execute(context.Background(), req(SourceOffline, "1.3.0")); j.State != StateFailed || stepState(j, StepVerify) != StepFailed {
		t.Errorf("tampered: %s %+v", j.State, j.Steps)
	}

	arm := offlinePackage(t, "1.3.0", "arm64", images)
	placePackage(t, r, arm, k.sign(arm, release.PurposeFile))
	if j := r.Execute(context.Background(), req(SourceOffline, "1.3.0")); j.State != StateFailed || !strings.Contains(j.Error, "arm64") {
		t.Errorf("foreign arch: %s %s", j.State, j.Error)
	}

	other := newKeypair(t)
	pkg = offlinePackage(t, "1.3.0", "amd64", images)
	placePackage(t, r, pkg, other.sign(pkg, release.PurposeFile))
	if j := r.Execute(context.Background(), req(SourceOffline, "1.3.0")); j.State != StateFailed {
		t.Errorf("foreign key: %s", j.State)
	}
	if fd.called("load") {
		t.Error("loaded images from a rejected package")
	}
}

func TestLoadMarksInterruptedJob(t *testing.T) {
	r, _, _ := setup(t)
	r.Shared().WriteStatus(&Status{Job: &Job{ID: "abc", State: StateRunning, Steps: []Step{{Key: StepBackup, State: StepActive}}}})
	r.Load()
	st, _ := r.Shared().ReadStatus()
	if st.Job.State != StateInterrupted || st.Job.Steps[0].State != StepFailed || !st.Fresh(r.now()) {
		t.Errorf("status = %+v", st.Job)
	}
}

func TestRequestRoundTrip(t *testing.T) {
	d := Dir(t.TempDir())
	os.MkdirAll(d.Path(SpoolDir), 0o700)
	if r, err := d.TakeRequest(); r != nil || err != nil {
		t.Fatalf("empty spool: %v %v", r, err)
	}
	in := req(SourceOnline, "1.3.0")
	if err := d.WriteRequest(in); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteRequest(in); err == nil {
		t.Error("second pending request accepted")
	}
	out, err := d.TakeRequest()
	if err != nil || out.ID != in.ID || out.Version != "1.3.0" {
		t.Fatalf("took %+v, %v", out, err)
	}
	if d.PendingRequest() {
		t.Error("request not removed")
	}

	for _, bad := range []string{
		`{"id":"x","source":"online","version":"1.3.0"}`,
		`{"id":"0123456789abcdef","source":"shell","version":"1.3.0"}`,
		`{"id":"0123456789abcdef","source":"online","version":"1.3.0+$(reboot)"}`,
		`not json`,
	} {
		os.WriteFile(d.Path(RequestFile), []byte(bad), 0o600)
		if r, err := d.TakeRequest(); err == nil {
			t.Errorf("accepted %s: %+v", bad, r)
		}
		if d.PendingRequest() {
			t.Errorf("invalid request %s left behind", bad)
		}
	}
}

func TestEnvHelpers(t *testing.T) {
	env := []byte("# BASTION_VERSION=old\nA=1\r\nBASTION_VERSION=\"1.2.0\"\nUPDATE_URL=\n")
	if v := EnvValue(env, "BASTION_VERSION"); v != "1.2.0" {
		t.Errorf("version %q", v)
	}
	if v, ok := EnvLookup(env, "UPDATE_URL"); !ok || v != "" {
		t.Errorf("empty value: %q %v", v, ok)
	}
	if _, ok := EnvLookup(env, "MISSING"); ok {
		t.Error("missing key found")
	}
	out := string(SetEnv(env, "BASTION_VERSION", "1.3.0"))
	if !strings.Contains(out, "# BASTION_VERSION=old\n") || !strings.Contains(out, "\nBASTION_VERSION=1.3.0\n") || !strings.Contains(out, "A=1\r\n") {
		t.Errorf("SetEnv = %q", out)
	}
	if out := string(SetEnv([]byte("A=1"), "B", "2")); out != "A=1\nB=2\n" {
		t.Errorf("append = %q", out)
	}
}

func TestPruneBackups(t *testing.T) {
	r, _, dir := setup(t)
	r.KeepBackups = 2
	b := filepath.Join(dir, "backups")
	for i, n := range []string{"upgrade-a", "upgrade-b", "upgrade-c", "daily"} {
		p := filepath.Join(b, n)
		os.Mkdir(p, 0o700)
		os.WriteFile(filepath.Join(p, "next-terminal.db"), []byte("x"), 0o600)
		ts := time.Now().Add(time.Duration(i) * time.Hour)
		os.Chtimes(p, ts, ts)
	}
	os.WriteFile(filepath.Join(b, "upgrade-file.db"), []byte("x"), 0o600)
	r.pruneBackups()
	left, _ := os.ReadDir(b)
	var names []string
	for _, e := range left {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "daily,upgrade-b,upgrade-c,upgrade-file.db" {
		t.Errorf("left %v", names)
	}
}

// 一键升级只支持 SQLite：找不到数据库文件（如 MySQL 部署）时不停服、不改任何东西
func TestUpgradeRefusesWithoutSQLite(t *testing.T) {
	k := newKeypair(t)
	r, fd, dir := setup(t)
	r.Verifier = k.v
	useSite(t, r, newReleaseSite(t, k))
	os.Remove(fd.dbPath())
	os.Remove(fd.dbPath() + "-wal")
	j := r.Execute(context.Background(), req(SourceOnline, "1.3.0"))
	if j.State != StateFailed || stepState(j, StepBackup) != StepFailed || !strings.Contains(j.Error, "SQLite") {
		t.Fatalf("state %s: %s", j.State, j.Error)
	}
	if fd.called("compose stop") || fd.called("compose up") || fd.running != "1.2.0" {
		t.Errorf("touched the running server: %v", fd.calls)
	}
	env, _ := os.ReadFile(filepath.Join(dir, ".env"))
	if EnvValue(env, VersionEnv) != "1.2.0" {
		t.Error("version changed")
	}
}

// 备份失败（停服之后）时重新启动原版本
func TestBackupFailureRestartsOldVersion(t *testing.T) {
	k := newKeypair(t)
	r, fd, dir := setup(t)
	r.Verifier = k.v
	useSite(t, r, newReleaseSite(t, k))
	// 备份目录被一个同名文件占住，os.Mkdir 失败
	os.RemoveAll(filepath.Join(dir, "backups"))
	os.WriteFile(filepath.Join(dir, "backups"), []byte("x"), 0o600)
	j := r.Execute(context.Background(), req(SourceOnline, "1.3.0"))
	if j.State != StateFailed || stepState(j, StepBackup) != StepFailed {
		t.Fatalf("state %s: %s steps %+v", j.State, j.Error, j.Steps)
	}
	if fd.running != "1.2.0" || fd.readDB() != "DB-1.2.0" {
		t.Errorf("running %q db %q", fd.running, fd.readDB())
	}
}

func TestCopyFileRefusesSymlinks(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("root only"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "next-terminal.db-wal")
	if err := os.Symlink(secret, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	// 备份：data/sqlite 里被放进的符号链接不能被跟随
	if _, err := copyFile(link, filepath.Join(dir, "backup")); err == nil {
		t.Error("copied through a symlinked source")
	}
	if _, err := os.Lstat(filepath.Join(dir, "backup")); !errors.Is(err, os.ErrNotExist) {
		t.Error("backup file created from a symlink")
	}
	// 恢复：目标是符号链接时不能写穿
	src := filepath.Join(dir, "good")
	if err := os.WriteFile(src, []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := copyFile(src, link); err == nil {
		t.Error("wrote through a symlinked destination")
	}
	if b, _ := os.ReadFile(secret); string(b) != "root only" {
		t.Errorf("link target overwritten: %q", b)
	}
	// 普通文件照常复制；源文件不存在仍返回 ErrNotExist（备份时据此跳过 -wal/-shm）
	if n, err := copyFile(src, filepath.Join(dir, "copy")); err != nil || n != 2 {
		t.Errorf("regular copy: %d %v", n, err)
	}
	if _, err := copyFile(filepath.Join(dir, "missing"), filepath.Join(dir, "x")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing source: %v", err)
	}
}

func TestScanPackageNotes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "p.tar.gz")
	if err := os.WriteFile(p, offlinePackage(t, "1.3.0", "amd64", gz(t, nil)), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := ScanPackage(p, nil)
	if err != nil || len(info.Notes) != 1 || info.Notes[0].Version != "1.3.0" || info.Notes[0].NotesZh != "说明" {
		t.Fatalf("%v %+v", err, info)
	}
}
