// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package sshd

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"next-terminal/server/api"
	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/common/term"
	"next-terminal/server/global/session"
	"next-terminal/server/i18n"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"

	"github.com/gliderlabs/ssh"
	"github.com/pkg/sftp"
)

// SFTP 代理：客户端的每个 SFTP 请求转成对目标主机的 SFTP 调用。
// 权限与网页文件管理一致，取自会话（创建会话时按授权策略写入）：浏览总是允许；下载、上传（含覆盖、改属性、建链接）、
// 删除、重命名、新建目录分别受对应开关控制。上传、下载、删除、重命名、新建目录写入文件日志。

type sftpPerms struct {
	upload, download, del, rename, mkdir bool
}

func sessionSftpPerms(s *model.Session) sftpPerms {
	return sftpPerms{
		upload:   s.Upload == "1",
		download: s.Download == "1",
		del:      s.Delete == "1",
		rename:   s.Rename == "1",
		mkdir:    s.CreateDir == "1",
	}
}

// sftpBackend 目标主机上的 SFTP 操作（*sftp.Client 的子集，测试里替换）
type sftpBackend interface {
	ReadDir(p string) ([]os.FileInfo, error)
	Stat(p string) (os.FileInfo, error)
	Lstat(p string) (os.FileInfo, error)
	ReadLink(p string) (string, error)
	Remove(path string) error
	RemoveDirectory(path string) error
	Mkdir(path string) error
	Rename(oldname, newname string) error
	PosixRename(oldname, newname string) error
	Symlink(oldname, newname string) error
	Chmod(path string, mode os.FileMode) error
	Chown(path string, uid, gid int) error
	Chtimes(path string, atime, mtime time.Time) error
	Truncate(path string, size int64) error
}

// 本代理专用的文件日志动作（网页文件管理没有这两种操作）
const (
	storageLogActionSetstat = "setstat" // 修改属性：权限、属主、截断
	storageLogActionSymlink = "symlink" // 创建符号链接
)

// sftpTouchEvery 传输数据期间刷新会话活跃时间的间隔：大文件传输不被会话空闲超时断开
const sftpTouchEvery = 10 * time.Second

// sftpRW 可读写的远程文件句柄（*sftp.File）
type sftpRW interface {
	io.ReaderAt
	io.WriterAt
}

type sftpProxy struct {
	backend sftpBackend
	perms   sftpPerms
	// 文件日志与活跃时间（测试里替换）
	record func(action, file string)
	touch  func()
	// 打开文件（读写的文件句柄由 *sftp.Client 返回，测试里替换）
	openRead  func(path string) (io.ReaderAt, error)
	openWrite func(path string, flags int) (sftpRW, error)
}

func newSftpProxy(c *sftp.Client, s *model.Session, touch func()) *sftpProxy {
	p := &sftpProxy{backend: c, perms: sessionSftpPerms(s), touch: touch}
	assetId, sessionId, userId := s.AssetId, s.ID, s.Creator
	p.record = func(action, file string) {
		_ = service.StorageLogService.Save(context.Background(), assetId, sessionId, userId, action, truncateRunes(file, 200))
	}
	p.openRead = func(path string) (io.ReaderAt, error) { return c.Open(path) }
	p.openWrite = func(path string, flags int) (sftpRW, error) { return c.OpenFile(path, flags) }
	return p
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

func (p *sftpProxy) handlers() sftp.Handlers {
	return sftp.Handlers{FileGet: p, FilePut: p, FileCmd: p, FileList: p}
}

func (p *sftpProxy) active() {
	if p.touch != nil {
		p.touch()
	}
}

// trackedFile 包装远程文件句柄：传输期间定期刷新活跃时间；第一次真正读到数据（或读到文件末尾）时才记下载日志
type trackedFile struct {
	r        io.ReaderAt
	w        io.WriterAt
	c        io.Closer
	touch    func()
	onRead   func()
	mu       sync.Mutex
	last     time.Time
	readSeen bool
}

func (p *sftpProxy) track(f any, path string, logRead bool) *trackedFile {
	t := &trackedFile{touch: p.active, last: time.Now()}
	t.r, _ = f.(io.ReaderAt)
	t.w, _ = f.(io.WriterAt)
	t.c, _ = f.(io.Closer)
	if logRead {
		t.onRead = func() { p.record(nt.StorageLogActionDownload, path) }
	}
	return t
}

func (t *trackedFile) tick(read bool) {
	t.mu.Lock()
	now := time.Now()
	touch := now.Sub(t.last) >= sftpTouchEvery
	if touch {
		t.last = now
	}
	first := read && !t.readSeen && t.onRead != nil
	if read {
		t.readSeen = true
	}
	t.mu.Unlock()
	if touch {
		t.touch()
	}
	if first {
		t.onRead()
	}
}

func (t *trackedFile) ReadAt(b []byte, off int64) (int, error) {
	if t.r == nil {
		return 0, sftp.ErrSSHFxPermissionDenied
	}
	n, err := t.r.ReadAt(b, off)
	t.tick(n > 0 || errors.Is(err, io.EOF))
	return n, err
}

func (t *trackedFile) WriteAt(b []byte, off int64) (int, error) {
	if t.w == nil {
		return 0, sftp.ErrSSHFxPermissionDenied
	}
	n, err := t.w.WriteAt(b, off)
	t.tick(false)
	return n, err
}

// Close 由 pkg/sftp 在客户端关闭句柄时调用
func (t *trackedFile) Close() error {
	if t.c == nil {
		return nil
	}
	return t.c.Close()
}

// openFlags 把 SFTP 的打开标志转成 os.OpenFile 的标志
func openFlags(r *sftp.Request, read bool) int {
	pf := r.Pflags()
	flags := os.O_WRONLY
	if read {
		flags = os.O_RDWR
	}
	if pf.Append {
		flags |= os.O_APPEND
	}
	if pf.Creat {
		flags |= os.O_CREATE
	}
	if pf.Trunc {
		flags |= os.O_TRUNC
	}
	if pf.Excl {
		flags |= os.O_EXCL
	}
	return flags
}

// Fileread 下载
func (p *sftpProxy) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	p.active()
	if !p.perms.download {
		return nil, sftp.ErrSSHFxPermissionDenied
	}
	f, err := p.openRead(r.Filepath)
	if err != nil {
		return nil, err
	}
	return p.track(f, r.Filepath, true), nil
}

// Filewrite 上传（新建或覆盖，只写）
func (p *sftpProxy) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	p.active()
	if !p.perms.upload {
		return nil, sftp.ErrSSHFxPermissionDenied
	}
	f, err := p.openWrite(r.Filepath, openFlags(r, false))
	if err != nil {
		return nil, err
	}
	p.record(nt.StorageLogActionUpload, r.Filepath)
	return p.track(f, r.Filepath, false), nil
}

// OpenFile 以读写方式打开（同一个句柄既读又写）：需要上传和下载两项权限
func (p *sftpProxy) OpenFile(r *sftp.Request) (sftp.WriterAtReaderAt, error) {
	p.active()
	if !p.perms.upload || !p.perms.download {
		return nil, sftp.ErrSSHFxPermissionDenied
	}
	f, err := p.openWrite(r.Filepath, openFlags(r, true))
	if err != nil {
		return nil, err
	}
	p.record(nt.StorageLogActionUpload, r.Filepath)
	return p.track(f, r.Filepath, true), nil
}

// Filecmd 改属性、重命名、删除、建目录、建链接
func (p *sftpProxy) Filecmd(r *sftp.Request) error {
	p.active()
	switch r.Method {
	case "Setstat":
		if !p.perms.upload {
			return sftp.ErrSSHFxPermissionDenied
		}
		return p.setstat(r)
	case "Rename":
		if !p.perms.rename {
			return sftp.ErrSSHFxPermissionDenied
		}
		if err := p.backend.Rename(r.Filepath, r.Target); err != nil {
			return err
		}
		p.record(nt.StorageLogActionRename, r.Filepath+" -> "+r.Target)
		return nil
	case "Rmdir":
		if !p.perms.del {
			return sftp.ErrSSHFxPermissionDenied
		}
		if err := p.backend.RemoveDirectory(r.Filepath); err != nil {
			return err
		}
		p.record(nt.StorageLogActionRm, r.Filepath)
		return nil
	case "Remove":
		if !p.perms.del {
			return sftp.ErrSSHFxPermissionDenied
		}
		if err := p.backend.Remove(r.Filepath); err != nil {
			return err
		}
		p.record(nt.StorageLogActionRm, r.Filepath)
		return nil
	case "Mkdir":
		if !p.perms.mkdir {
			return sftp.ErrSSHFxPermissionDenied
		}
		if err := p.backend.Mkdir(r.Filepath); err != nil {
			return err
		}
		p.record(nt.StorageLogActionMkdir, r.Filepath)
		return nil
	case "Symlink":
		// 符号链接可以把受限目录的内容链接出来：与上传同样需要上传权限
		if !p.perms.upload {
			return sftp.ErrSSHFxPermissionDenied
		}
		// pkg/sftp 按 symlink(target, linkpath) 填写：Filepath 是链接指向的目标（原样，可为相对路径），Target 是新建的链接
		target, link := r.Filepath, r.Target
		if target == "" || link == "" || strings.ContainsRune(target, 0) {
			return sftp.ErrSSHFxBadMessage
		}
		target = path.Clean(target)
		if err := p.backend.Symlink(target, link); err != nil {
			return err
		}
		p.record(storageLogActionSymlink, link+" -> "+target)
		return nil
	default:
		// 硬链接等其他操作不支持
		return sftp.ErrSSHFxOpUnsupported
	}
}

// PosixRename 覆盖式重命名（posix-rename@openssh.com）：目标已存在时等于删除它，还需要删除权限
func (p *sftpProxy) PosixRename(r *sftp.Request) error {
	p.active()
	if !p.perms.rename {
		return sftp.ErrSSHFxPermissionDenied
	}
	if !p.perms.del {
		if _, err := p.backend.Lstat(r.Target); err == nil {
			return sftp.ErrSSHFxPermissionDenied
		}
	}
	if err := p.backend.PosixRename(r.Filepath, r.Target); err != nil {
		return err
	}
	p.record(nt.StorageLogActionRename, r.Filepath+" -> "+r.Target)
	return nil
}

func (p *sftpProxy) setstat(r *sftp.Request) error {
	attrs := r.Attributes()
	flags := r.AttrFlags()
	var changes []string
	if flags.Size {
		if err := p.backend.Truncate(r.Filepath, int64(attrs.Size)); err != nil {
			return err
		}
		changes = append(changes, "size="+strconv.FormatUint(attrs.Size, 10))
	}
	if flags.Permissions {
		if err := p.backend.Chmod(r.Filepath, attrs.FileMode()); err != nil {
			return err
		}
		changes = append(changes, "mode="+strconv.FormatUint(uint64(attrs.FileMode().Perm()), 8))
	}
	if flags.UidGid {
		if err := p.backend.Chown(r.Filepath, int(attrs.UID), int(attrs.GID)); err != nil {
			return err
		}
		changes = append(changes, "owner="+strconv.FormatUint(uint64(attrs.UID), 10)+":"+strconv.FormatUint(uint64(attrs.GID), 10))
	}
	if flags.Acmodtime {
		if err := p.backend.Chtimes(r.Filepath, time.Unix(int64(attrs.Atime), 0), time.Unix(int64(attrs.Mtime), 0)); err != nil {
			return err
		}
	}
	// 只改时间戳（上传后保留修改时间）不记日志，其余属性变化记一条
	if len(changes) > 0 {
		p.record(storageLogActionSetstat, r.Filepath+" ("+strings.Join(changes, ", ")+")")
	}
	return nil
}

type listerAt []os.FileInfo

func (l listerAt) ListAt(out []os.FileInfo, offset int64) (int, error) {
	if offset >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(out, l[offset:])
	if n < len(out) {
		return n, io.EOF
	}
	return n, nil
}

// Filelist 浏览目录、查看属性（总是允许，与网页文件管理一致）
func (p *sftpProxy) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	p.active()
	switch r.Method {
	case "List":
		items, err := p.backend.ReadDir(r.Filepath)
		if err != nil {
			return nil, err
		}
		return listerAt(items), nil
	case "Stat":
		fi, err := p.backend.Stat(r.Filepath)
		if err != nil {
			return nil, err
		}
		return listerAt{fi}, nil
	case "Readlink":
		target, err := p.backend.ReadLink(r.Filepath)
		if err != nil {
			return nil, err
		}
		return listerAt{linkInfo(target)}, nil
	}
	return nil, sftp.ErrSSHFxOpUnsupported
}

// Lstat 不跟随符号链接
func (p *sftpProxy) Lstat(r *sftp.Request) (sftp.ListerAt, error) {
	p.active()
	fi, err := p.backend.Lstat(r.Filepath)
	if err != nil {
		return nil, err
	}
	return listerAt{fi}, nil
}

// Readlink 读取符号链接目标
func (p *sftpProxy) Readlink(path string) (string, error) {
	p.active()
	return p.backend.ReadLink(path)
}

// linkInfo 旧版客户端经 Filelist 读取链接目标时，名称即目标
type linkInfo string

func (l linkInfo) Name() string       { return string(l) }
func (l linkInfo) Size() int64        { return 0 }
func (l linkInfo) Mode() os.FileMode  { return os.ModeSymlink | 0o777 }
func (l linkInfo) ModTime() time.Time { return time.Time{} }
func (l linkInfo) IsDir() bool        { return false }
func (l linkInfo) Sys() any           { return nil }

// serveSftpProxy 建立到目标主机的 SFTP 连接并代理客户端请求，会话在此期间登记为在线
func serveSftpProxy(sess ssh.Session, sessionId string) (err error) {
	live, owned := false, false
	defer func() {
		if owned && !live && err != nil {
			service.SessionService.FailUnused(sessionId, api.NewSshClientError, err.Error())
		}
	}()
	release, ok := api.ReserveTunnel(sessionId)
	if !ok {
		return errors.New(i18n.Msg("会话已被占用"))
	}
	owned = true
	defer release()
	s, err := service.SessionService.FindByIdAndDecrypt(orgctx.Background(), sessionId)
	if err != nil {
		return err
	}
	if s.Status != nt.NoConnect {
		return errors.New(i18n.Msg("会话已被占用"))
	}

	ip, port := s.IP, s.Port
	if s.AccessGatewayId != "" && s.AccessGatewayId != "-" {
		g, err := service.GatewayService.GetGatewayById(s.AccessGatewayId)
		if err != nil {
			return errors.New(i18n.Msg("获取接入网关失败：" + err.Error()))
		}
		defer g.CloseSshTunnel(s.ID)
		exposedIP, exposedPort, err := g.OpenSshTunnel(s.ID, ip, port)
		if err != nil {
			return errors.New(i18n.Msg("开启SSH隧道失败：" + err.Error()))
		}
		ip, port = exposedIP, exposedPort
	}

	client, err := term.NewSshClient(term.AssetHostKeyID(s.AssetId), ip, port, s.Username, s.Password, s.PrivateKey, s.Passphrase)
	if err != nil {
		return err
	}
	sc, err := sftp.NewClient(client)
	if err != nil {
		_ = client.Close()
		return err
	}
	backend := &term.NextTerminal{SshClient: client, SftpClient: sc}

	patch := &model.Session{ConnectedTime: common.NowJsonTime(), Reviewed: true} // 没有录像，无需审阅
	marked, err := repository.SessionRepository.MarkConnected(orgctx.Background(), sessionId, patch)
	if err != nil {
		backend.Close()
		return err
	}
	if !marked {
		backend.Close()
		return errors.New(i18n.Msg("会话已取消"))
	}
	service.SessionService.NoteAssetAccess(s.AssetId)
	live = true
	ns := &session.Session{ID: s.ID, Protocol: s.Protocol, Mode: s.Mode, NextTerminal: backend, Observer: session.NewObserver(s.ID)}
	session.GlobalSessionManager.Add(ns)
	defer service.SessionService.CloseSessionById(sessionId, api.Normal, "用户正常退出")

	// 管理员强制断开、授权失效时会关闭到目标的连接：随之关闭客户端连接
	go func() {
		_ = client.Wait()
		_ = sess.Close()
	}()

	wd, err := sc.Getwd()
	if err != nil || wd == "" {
		wd = "/"
	}
	srv := sftp.NewRequestServer(sess, newSftpProxy(sc, &s, ns.Touch).handlers(), sftp.WithStartDirectory(wd))
	err = srv.Serve()
	_ = srv.Close()
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}
