// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"errors"
	"sync"

	"next-terminal/server/common/nt"
	"next-terminal/server/global/session"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
	"github.com/pkg/sftp"
)

var (
	errSessionForbidden = errors.New("您没有权限访问此会话")
	errSessionClosed    = errors.New("会话已断开")
)

// checkSessionOwner 只允许会话创建者本人操作会话（隧道、文件管理等）。
// 管理员查看或断开他人会话走监控、断开接口，由角色权限控制。
func checkSessionOwner(c echo.Context, s *model.Session) error {
	account, found := GetCurrentAccount(c)
	if !found {
		return errSessionForbidden
	}
	if s.Creator != account.ID {
		return errSessionForbidden
	}
	return nil
}

// findOwnSession 读取会话并校验归属与状态，用于文件管理、统计等接入期接口。
func findOwnSession(c echo.Context, sessionId string) (model.Session, error) {
	s, err := repository.SessionRepository.FindById(Ctx(c), sessionId)
	if err != nil {
		return s, err
	}
	if err := checkSessionOwner(c, &s); err != nil {
		return s, err
	}
	if s.Status == nt.Disconnected {
		return s, errSessionClosed
	}
	return s, nil
}

// findOwnSessionAndDecrypt 同 findOwnSession，但返回解密后的凭证信息。
func findOwnSessionAndDecrypt(c echo.Context, sessionId string) (model.Session, error) {
	s, err := service.SessionService.FindByIdAndDecrypt(Ctx(c), sessionId)
	if err != nil {
		return s, err
	}
	if err := checkSessionOwner(c, &s); err != nil {
		return s, err
	}
	if s.Status == nt.Disconnected {
		return s, errSessionClosed
	}
	return s, nil
}

// tunnelClaims 正在建立或使用隧道的会话，取消未连接会话时也要用同一把锁。
// 只查数据库状态时，同一会话的两个并发连接会同时通过检查，第二个会覆盖网关隧道并清空第一个的录像目录。
// 先读出凭证再认领时，取消请求还能在认领前删掉 no_connect 行，隧道却继续用内存里的凭证连上，库中不再有记录。
var tunnelClaims sync.Map

func reserveTunnel(sessionId string) (release func(), ok bool) {
	if _, loaded := tunnelClaims.LoadOrStore(sessionId, struct{}{}); loaded {
		return nil, false
	}
	return func() { tunnelClaims.Delete(sessionId) }, true
}

// ReserveTunnel 给非 HTTP 入口（如 sshd）占用会话。失败表示隧道或取消已经占着这个会话。
func ReserveTunnel(sessionId string) (release func(), ok bool) {
	return reserveTunnel(sessionId)
}

// findTunnelSession 用于建立隧道：先独占会话，再读取并解密。
// 成功时返回的 release 必须在隧道处理结束时调用。
func findTunnelSession(c echo.Context, sessionId string) (model.Session, func(), error) {
	s, err := repository.SessionRepository.FindById(Ctx(c), sessionId)
	if err != nil {
		return s, nil, err
	}
	if err := checkSessionOwner(c, &s); err != nil {
		return s, nil, err
	}
	if s.Status == nt.Disconnected {
		return s, nil, errSessionClosed
	}
	release, ok := reserveTunnel(sessionId)
	if !ok {
		return s, nil, errors.New("会话已被占用")
	}
	s, err = service.SessionService.FindByIdAndDecrypt(Ctx(c), sessionId)
	if err != nil {
		release()
		return s, nil, err
	}
	if err := checkSessionOwner(c, &s); err != nil || s.Status == nt.Disconnected || s.Status == nt.Connected || session.GlobalSessionManager.GetById(sessionId) != nil {
		release()
		if err != nil {
			return s, nil, err
		}
		if s.Status == nt.Disconnected {
			return s, nil, errSessionClosed
		}
		return s, nil, errors.New("会话已被占用")
	}
	return s, release, nil
}

// sessionSftp 获取在线 SSH 会话的 SFTP 客户端（按需创建）。
func sessionSftp(sessionId string) (*sftp.Client, error) {
	nextSession := session.GlobalSessionManager.GetById(sessionId)
	if nextSession == nil || nextSession.NextTerminal == nil {
		return nil, errors.New("获取会话失败")
	}
	return nextSession.NextTerminal.Sftp()
}
