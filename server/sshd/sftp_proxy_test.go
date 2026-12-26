// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package sshd

import (
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"next-terminal/server/common/nt"
	"next-terminal/server/model"

	"github.com/pkg/sftp"
)

type fakeBackend struct {
	calls []string
}

func (f *fakeBackend) call(s string) error { f.calls = append(f.calls, s); return nil }

func (f *fakeBackend) ReadDir(p string) ([]os.FileInfo, error) {
	return []os.FileInfo{linkInfo("a"), linkInfo("b"), linkInfo("c")}, f.call("ls " + p)
}
func (f *fakeBackend) Stat(p string) (os.FileInfo, error)  { return linkInfo(p), f.call("stat " + p) }
func (f *fakeBackend) Lstat(p string) (os.FileInfo, error) { return linkInfo(p), f.call("lstat " + p) }
func (f *fakeBackend) ReadLink(p string) (string, error)   { return "/target", f.call("readlink " + p) }
func (f *fakeBackend) Remove(p string) error               { return f.call("rm " + p) }
func (f *fakeBackend) RemoveDirectory(p string) error      { return f.call("rmdir " + p) }
func (f *fakeBackend) Mkdir(p string) error                { return f.call("mkdir " + p) }
func (f *fakeBackend) Rename(o, n string) error            { return f.call("mv " + o + " " + n) }
func (f *fakeBackend) PosixRename(o, n string) error       { return f.call("pmv " + o + " " + n) }
func (f *fakeBackend) Symlink(o, n string) error           { return f.call("ln " + o + " " + n) }
func (f *fakeBackend) Chmod(p string, m os.FileMode) error { return f.call("chmod " + p) }
func (f *fakeBackend) Chown(p string, u, g int) error      { return f.call("chown " + p) }
func (f *fakeBackend) Chtimes(p string, a, m time.Time) error {
	return f.call("touch " + p)
}
func (f *fakeBackend) Truncate(p string, n int64) error { return f.call("truncate " + p) }

type nopRW struct{}

func (nopRW) ReadAt(p []byte, off int64) (int, error)  { return 0, io.EOF }
func (nopRW) WriteAt(p []byte, off int64) (int, error) { return len(p), nil }

func newTestProxy(perms sftpPerms) (*sftpProxy, *fakeBackend, *[]string) {
	b := &fakeBackend{}
	var logs []string
	p := &sftpProxy{
		backend:   b,
		perms:     perms,
		record:    func(action, file string) { logs = append(logs, action+" "+file) },
		openRead:  func(string) (io.ReaderAt, error) { return nopRW{}, nil },
		openWrite: func(string, int) (sftpRW, error) { return nopRW{}, nil },
	}
	return p, b, &logs
}

func req(method, path, target string) *sftp.Request {
	r := sftp.NewRequest(method, path)
	r.Target = target
	return r
}

func denied(err error) bool { return errors.Is(err, sftp.ErrSSHFxPermissionDenied) }

// 授权策略关闭的操作全部拒绝，且不触达目标主机、不写文件日志；浏览总是允许
func TestSftpProxyDeniesByPolicy(t *testing.T) {
	p, b, logs := newTestProxy(sftpPerms{})
	if _, err := p.Fileread(req("Get", "/etc/shadow", "")); !denied(err) {
		t.Fatalf("download: %v", err)
	}
	if _, err := p.Filewrite(req("Put", "/root/.bashrc", "")); !denied(err) {
		t.Fatalf("upload: %v", err)
	}
	for _, r := range []*sftp.Request{
		req("Setstat", "/x", ""), req("Rename", "/a", "/b"), req("Remove", "/a", ""), req("Rmdir", "/d", ""),
		req("Mkdir", "/d", ""), req("Symlink", "/link", "/etc"),
	} {
		if err := p.Filecmd(r); !denied(err) {
			t.Errorf("%s allowed: %v", r.Method, err)
		}
	}
	if err := p.PosixRename(req("PosixRename", "/a", "/b")); !denied(err) {
		t.Errorf("posix-rename allowed: %v", err)
	}
	if err := p.Filecmd(req("Link", "/a", "/b")); !errors.Is(err, sftp.ErrSSHFxOpUnsupported) {
		t.Errorf("hard link: %v", err)
	}
	if len(b.calls) != 0 || len(*logs) != 0 {
		t.Fatalf("denied operations reached the target: %v %v", b.calls, *logs)
	}
	l, err := p.Filelist(req("List", "/home", ""))
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]os.FileInfo, 2)
	if n, err := l.ListAt(buf, 0); n != 2 || err != nil {
		t.Fatalf("ListAt(0) = %d %v", n, err)
	}
	if n, err := l.ListAt(buf, 2); n != 1 || err != io.EOF {
		t.Fatalf("ListAt(2) = %d %v", n, err)
	}
	if _, err := p.Lstat(req("Lstat", "/home", "")); err != nil {
		t.Fatal(err)
	}
}

func TestSftpProxyAllowedOpsAreLogged(t *testing.T) {
	p, b, logs := newTestProxy(sftpPerms{upload: true, download: true, del: true, rename: true, mkdir: true})
	rd, err := p.Fileread(req("Get", "/srv/a.log", ""))
	if err != nil {
		t.Fatal(err)
	}
	if len(*logs) != 0 {
		t.Fatalf("download logged before any data was read: %v", *logs)
	}
	_, _ = rd.ReadAt(make([]byte, 8), 0)
	_, _ = rd.ReadAt(make([]byte, 8), 8)
	w := req("Put", "/srv/b.bin", "")
	w.Flags = 0x02 | 0x08 | 0x10 // WRITE | CREAT | TRUNC
	if _, err := p.Filewrite(w); err != nil {
		t.Fatal(err)
	}
	for _, r := range []*sftp.Request{req("Rename", "/srv/b.bin", "/srv/c.bin"), req("Remove", "/srv/c.bin", ""), req("Mkdir", "/srv/d", ""), req("Rmdir", "/srv/d", "")} {
		if err := p.Filecmd(r); err != nil {
			t.Fatalf("%s: %v", r.Method, err)
		}
	}
	want := []string{
		nt.StorageLogActionDownload + " /srv/a.log",
		nt.StorageLogActionUpload + " /srv/b.bin",
		nt.StorageLogActionRename + " /srv/b.bin -> /srv/c.bin",
		nt.StorageLogActionRm + " /srv/c.bin",
		nt.StorageLogActionMkdir + " /srv/d",
		nt.StorageLogActionRm + " /srv/d",
	}
	if strings.Join(*logs, "|") != strings.Join(want, "|") {
		t.Fatalf("file logs:\n got %v\nwant %v", *logs, want)
	}
	if len(b.calls) != 4 {
		t.Fatalf("backend calls: %v", b.calls)
	}
}

func TestSessionSftpPerms(t *testing.T) {
	p := sessionSftpPerms(&model.Session{Upload: "1", Download: "0", Delete: "1", Rename: "0", CreateDir: "1"})
	if !p.upload || p.download || !p.del || p.rename || !p.mkdir {
		t.Fatalf("perms: %+v", p)
	}
}

// Symlink：pkg/sftp 里 Filepath 是链接目标、Target 是新建的链接，转给 sftp.Client.Symlink(目标, 链接)
func TestSftpProxySymlinkArguments(t *testing.T) {
	p, b, logs := newTestProxy(sftpPerms{upload: true})
	r := req("Symlink", "", "/srv/app/link")
	r.Filepath = "../data/current" // 与 requestFromPacket 一致：链接目标原样保留
	if err := p.Filecmd(r); err != nil {
		t.Fatal(err)
	}
	if strings.Join(b.calls, "|") != "ln ../data/current /srv/app/link" {
		t.Fatalf("backend calls: %v", b.calls)
	}
	if len(*logs) != 1 || !strings.HasPrefix((*logs)[0], storageLogActionSymlink+" /srv/app/link -> ../data/current") {
		t.Fatalf("logs: %v", *logs)
	}
	empty := req("Symlink", "", "/srv/x")
	empty.Filepath = ""
	if err := p.Filecmd(empty); err == nil {
		t.Fatal("empty target accepted")
	}
}

// 读写方式打开同一句柄：需要上传和下载两项权限
func TestSftpProxyOpenFileReadWrite(t *testing.T) {
	r := req("Open", "/srv/db.sqlite", "")
	r.Flags = 0x01 | 0x02 // READ | WRITE
	for _, perms := range []sftpPerms{{upload: true}, {download: true}} {
		p, _, logs := newTestProxy(perms)
		if _, err := p.OpenFile(r); !denied(err) {
			t.Fatalf("%+v: read-write open allowed: %v", perms, err)
		}
		if len(*logs) != 0 {
			t.Fatalf("denied open logged: %v", *logs)
		}
	}
	p, _, logs := newTestProxy(sftpPerms{upload: true, download: true})
	f, err := p.OpenFile(r)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.ReadAt(make([]byte, 4), 0)
	want := []string{nt.StorageLogActionUpload + " /srv/db.sqlite", nt.StorageLogActionDownload + " /srv/db.sqlite"}
	if strings.Join(*logs, "|") != strings.Join(want, "|") {
		t.Fatalf("logs: %v", *logs)
	}
	var _ sftp.OpenFileWriter = p
}

// 覆盖式重命名到已存在的文件等于删除它：没有删除权限时拒绝；改属性记日志
func TestSftpProxyPosixRenameAndSetstat(t *testing.T) {
	p, b, _ := newTestProxy(sftpPerms{rename: true})
	if err := p.PosixRename(req("PosixRename", "/a", "/exists")); !denied(err) {
		t.Fatalf("overwrite without delete permission: %v", err)
	}
	for _, c := range b.calls {
		if strings.HasPrefix(c, "pmv") {
			t.Fatal("rename reached the target")
		}
	}
	p, _, _ = newTestProxy(sftpPerms{rename: true, del: true})
	if err := p.PosixRename(req("PosixRename", "/a", "/exists")); err != nil {
		t.Fatal(err)
	}

	p, _, logs := newTestProxy(sftpPerms{upload: true})
	// 属性标志只能由协议报文填入，所以经真实的 SFTP 客户端发送
	local, remote := net.Pipe()
	srv := sftp.NewRequestServer(remote, p.handlers())
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve() }()
	t.Cleanup(func() { _ = local.Close(); _ = remote.Close(); <-done })
	c, err := sftp.NewClientPipe(local, local)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Chmod("/srv/run.sh", 0o755); err != nil {
		t.Fatal(err)
	}
	if len(*logs) != 1 || !strings.HasPrefix((*logs)[0], storageLogActionSetstat+" /srv/run.sh (mode=755") {
		t.Fatalf("setstat log: %v", *logs)
	}
}

// 传输期间按间隔刷新会话活跃时间
func TestTrackedFileTouches(t *testing.T) {
	touches := 0
	f := &trackedFile{r: nopRW{}, w: nopRW{}, touch: func() { touches++ }, last: time.Now()}
	_, _ = f.WriteAt([]byte("x"), 0)
	if touches != 0 {
		t.Fatal("touched before the interval")
	}
	f.last = time.Now().Add(-sftpTouchEvery - time.Second)
	_, _ = f.WriteAt([]byte("x"), 1)
	_, _ = f.WriteAt([]byte("x"), 2)
	if touches != 1 {
		t.Fatalf("touches = %d, want 1", touches)
	}
}
