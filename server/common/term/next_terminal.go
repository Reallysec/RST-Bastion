// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package term

import (
	"bufio"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// sftpCloseTimeout 等待目标主机结束 SFTP 会话的最长时间
const sftpCloseTimeout = 3 * time.Second

type NextTerminal struct {
	SshClient    *ssh.Client
	SshSession   *ssh.Session
	StdinPipe    io.WriteCloser
	SftpClient   *sftp.Client
	Recorder     *Recorder
	StdoutReader *bufio.Reader

	sftpMu sync.Mutex
}

func NewNextTerminal(hostKeyId, ip string, port int, username, password, privateKey, passphrase string, rows, cols int, recording, term string, pipe bool) (*NextTerminal, error) {
	sshClient, err := NewSshClient(hostKeyId, ip, port, username, password, privateKey, passphrase)
	if err != nil {
		return nil, err
	}
	return newNT(sshClient, pipe, recording, term, rows, cols)
}

func NewNextTerminalUseSocks(hostKeyId, ip string, port int, username, password, privateKey, passphrase string, rows, cols int, recording, term string, pipe bool, socksProxyHost, socksProxyPort, socksProxyUsername, socksProxyPassword string) (*NextTerminal, error) {
	sshClient, err := NewSshClientUseSocks(hostKeyId, ip, port, username, password, privateKey, passphrase, socksProxyHost, socksProxyPort, socksProxyUsername, socksProxyPassword)
	if err != nil {
		return nil, err
	}
	return newNT(sshClient, pipe, recording, term, rows, cols)
}

func newNT(sshClient *ssh.Client, pipe bool, recording string, term string, rows int, cols int) (*NextTerminal, error) {
	sshSession, err := sshClient.NewSession()
	if err != nil {
		return nil, err
	}

	var stdoutReader *bufio.Reader
	if pipe {
		stdoutPipe, err := sshSession.StdoutPipe()
		if err != nil {
			return nil, err
		}
		stdoutReader = bufio.NewReader(stdoutPipe)
	}

	var stdinPipe io.WriteCloser
	if pipe {
		stdinPipe, err = sshSession.StdinPipe()
		if err != nil {
			return nil, err
		}
	}

	var recorder *Recorder
	if recording != "" {
		recorder, err = NewRecorder(recording, term, rows, cols)
		if err != nil {
			return nil, err
		}
	}

	terminal := NextTerminal{
		SshClient:    sshClient,
		SshSession:   sshSession,
		Recorder:     recorder,
		StdinPipe:    stdinPipe,
		StdoutReader: stdoutReader,
	}

	return &terminal, nil
}

func (ret *NextTerminal) Write(p []byte) (int, error) {
	if ret.StdinPipe == nil {
		return 0, errors.New("pipe is not open")
	}
	return ret.StdinPipe.Write(p)
}

func (ret *NextTerminal) Close() {
	ret.closeSftp()

	if ret.SshSession != nil {
		_ = ret.SshSession.Close()
	}

	if ret.SshClient != nil {
		_ = ret.SshClient.Close()
	}

	if ret.Recorder != nil {
		ret.Recorder.Close()
	}
}

// closeSftp 关闭已打开的 SFTP 客户端，否则目标主机上的 sftp-server 进程会残留。
// 关闭要等目标主机响应，打开 SFTP 时也一直持有 sftpMu；目标主机失去响应时不能一直等，
// 超时后由调用方断开 SSH 连接，后台协程随之结束。
func (ret *NextTerminal) closeSftp() {
	done := make(chan struct{})
	go func() {
		defer close(done)
		ret.sftpMu.Lock()
		defer ret.sftpMu.Unlock()
		if ret.SftpClient != nil {
			_ = ret.SftpClient.Close()
			ret.SftpClient = nil
		}
	}()
	select {
	case <-done:
	case <-time.After(sftpCloseTimeout):
	}
}

func (ret *NextTerminal) WindowChange(h int, w int) error {
	return ret.SshSession.WindowChange(h, w)
}

func (ret *NextTerminal) RequestPty(term string, h, w int) error {
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}

	return ret.SshSession.RequestPty(term, h, w, modes)
}

func (ret *NextTerminal) Shell() error {
	return ret.SshSession.Shell()
}

// Sftp 返回复用的 SFTP 客户端，首次调用时创建，可并发调用。
func (ret *NextTerminal) Sftp() (*sftp.Client, error) {
	ret.sftpMu.Lock()
	defer ret.sftpMu.Unlock()
	if ret.SftpClient != nil {
		return ret.SftpClient, nil
	}
	if ret.SshClient == nil {
		return nil, errors.New("ssh client is nil")
	}
	client, err := sftp.NewClient(ret.SshClient)
	if err != nil {
		return nil, err
	}
	ret.SftpClient = client
	return client, nil
}
