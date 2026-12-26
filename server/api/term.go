// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"encoding/base64"
	"encoding/json"
	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"path"
	"strconv"

	"next-terminal/server/common/guacamole"
	"next-terminal/server/common/term"
	"next-terminal/server/config"
	"next-terminal/server/dto"
	"next-terminal/server/global/session"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v4"
)

const (
	Closed    = 0
	Connected = 1
	Data      = 2
	Resize    = 3
	Ping      = 4
)

type WebTerminalApi struct {
}

func (api WebTerminalApi) SshEndpoint(c echo.Context) error {
	ws, err := UpGrader.Upgrade(c.Response().Writer, c.Request(), nil)
	if err != nil {
		return err
	}

	defer func() {
		_ = ws.Close()
	}()
	ctx := Ctx(c)

	sessionId := c.Param("id")
	cols, _ := strconv.Atoi(c.QueryParam("cols"))
	rows, _ := strconv.Atoi(c.QueryParam("rows"))

	s, release, err := findTunnelSession(c, sessionId)
	if err != nil {
		return WriteMessage(ws, dto.NewMessage(Closed, err.Error()))
	}
	defer release()

	// 隧道登记成功前失败：记下原因并清除凭证。已连上之后由读循环关闭。
	live := false
	failReason := "连接未完成"
	defer func() {
		if !live {
			service.SessionService.FailUnused(sessionId, NewSshClientError, failReason)
		}
	}()

	if err := api.permissionCheck(c, s.AssetId); err != nil {
		failReason = err.Error()
		return WriteMessage(ws, dto.NewMessage(Closed, failReason))
	}
	// 命令过滤器在建立会话时加载；读取失败时拒绝建立会话，不放开限制
	guard, err := service.CommandFilterService.LoadCommandGuard(s.CommandFilterId)
	if err != nil {
		failReason = err.Error()
		return WriteMessage(ws, dto.NewMessage(Closed, failReason))
	}

	var (
		username   = s.Username
		password   = s.Password
		privateKey = s.PrivateKey
		passphrase = s.Passphrase
		ip         = s.IP
		port       = s.Port
	)

	if s.AccessGatewayId != "" && s.AccessGatewayId != "-" {
		g, err := service.GatewayService.GetGatewayById(s.AccessGatewayId)
		if err != nil {
			failReason = "获取接入网关失败：" + err.Error()
			return WriteMessage(ws, dto.NewMessage(Closed, failReason))
		}

		defer g.CloseSshTunnel(s.ID)
		exposedIP, exposedPort, err := g.OpenSshTunnel(s.ID, ip, port)
		if err != nil {
			failReason = "创建隧道失败：" + err.Error()
			return WriteMessage(ws, dto.NewMessage(Closed, failReason))
		}
		ip = exposedIP
		port = exposedPort
	}

	recording := ""
	var isRecording = false
	property, err := repository.PropertyRepository.FindByName(ctx, guacamole.EnableRecording)
	if err == nil && property.Value == "true" {
		isRecording = true
	}

	if isRecording {
		recording = path.Join(config.GlobalCfg.Guacd.Recording, sessionId, "recording.cast")
	}

	attributes, err := repository.AssetRepository.FindAssetAttrMapByAssetId(ctx, s.AssetId)
	if err != nil {
		failReason = "获取资产属性失败：" + err.Error()
		return WriteMessage(ws, dto.NewMessage(Closed, failReason))
	}

	var xterm = "xterm-256color"
	var nextTerminal *term.NextTerminal
	if "true" == attributes[nt.SocksProxyEnable] {
		nextTerminal, err = term.NewNextTerminalUseSocks(term.AssetHostKeyID(s.AssetId), ip, port, username, password, privateKey, passphrase, rows, cols, recording, xterm, true, attributes[nt.SocksProxyHost], attributes[nt.SocksProxyPort], attributes[nt.SocksProxyUsername], attributes[nt.SocksProxyPassword])
	} else {
		nextTerminal, err = term.NewNextTerminal(term.AssetHostKeyID(s.AssetId), ip, port, username, password, privateKey, passphrase, rows, cols, recording, xterm, true)
	}

	if err != nil {
		failReason = "创建SSH客户端失败：" + err.Error()
		return WriteMessage(ws, dto.NewMessage(Closed, failReason))
	}
	// 登记到会话管理器之前任何一步失败都要关闭 SSH 连接；登记之后由 CloseSessionById 负责
	registered := false
	defer func() {
		if !registered {
			nextTerminal.Close()
		}
	}()

	if err := nextTerminal.RequestPty(xterm, rows, cols); err != nil {
		failReason = "创建终端失败：" + err.Error()
		_ = WriteMessage(ws, dto.NewMessage(Closed, failReason))
		return nil
	}

	if err := nextTerminal.Shell(); err != nil {
		failReason = "启动终端失败：" + err.Error()
		_ = WriteMessage(ws, dto.NewMessage(Closed, failReason))
		return nil
	}

	sessionForUpdate := model.Session{
		ConnectionId: sessionId,
		Width:        cols,
		Height:       rows,
		// 隧道已建立即视为已连接：不依赖客户端调用 /connect，否则拦截该请求的会话会被当作未建立而删除审计记录
		Status:        nt.Connected,
		ConnectedTime: common.NowJsonTime(),
		Recording:     recording,
	}
	if sessionForUpdate.Recording == "" {
		// 未录屏时无需审计
		sessionForUpdate.Reviewed = true
	}
	// 行必须还在，且仍是未连接。取消请求若已删掉它，这里会得到 0 行，不能再把隧道留在内存里。
	marked, err := repository.SessionRepository.MarkConnected(ctx, sessionId, &sessionForUpdate)
	if err != nil {
		failReason = "保存会话状态失败：" + err.Error()
		return err
	}
	if !marked {
		failReason = "会话已取消"
		return WriteMessage(ws, dto.NewMessage(Closed, failReason))
	}
	service.SessionService.NoteAssetAccess(s.AssetId)

	if err := WriteMessage(ws, dto.NewMessage(Connected, "")); err != nil {
		failReason = "通知浏览器失败：" + err.Error()
		return err
	}

	nextSession := &session.Session{
		ID:           s.ID,
		Protocol:     s.Protocol,
		Mode:         s.Mode,
		WebSocket:    ws,
		GuacdTunnel:  nil,
		NextTerminal: nextTerminal,
		Observer:     session.NewObserver(s.ID),
	}
	session.GlobalSessionManager.Add(nextSession)
	registered = true
	live = true

	termHandler := NewTermHandler(s.Creator, s.AssetId, sessionId, cols, isRecording, nextSession, nextTerminal, guard)
	termHandler.Start()
	defer termHandler.Stop()
	// 会话共享：有操作权的加入者经由同一个入口输入
	nextSession.SetInput(termHandler.WriteAs)
	NotifyShareResize(nextSession, cols, rows)
	defer ForgetShareTermSize(sessionId)

	for {
		_, message, err := ws.ReadMessage()
		if err != nil {
			// web socket会话关闭后主动关闭ssh会话
			service.SessionService.CloseSessionById(sessionId, Normal, "用户正常退出")
			break
		}

		msg, err := dto.ParseMessage(string(message))
		if err != nil {
			continue
		}

		switch msg.Type {
		case Resize:
			decodeString, err := base64.StdEncoding.DecodeString(msg.Content)
			if err != nil {
				continue
			}
			var winSize dto.WindowSize
			err = json.Unmarshal(decodeString, &winSize)
			if err != nil {
				continue
			}
			if err := termHandler.WindowChange(winSize.Rows, winSize.Cols); err != nil {
			}
			notifyShareResize(nextSession, winSize.Cols, winSize.Rows)
			_ = repository.SessionRepository.UpdateWindowSizeById(ctx, winSize.Cols, winSize.Rows, sessionId)
		case Data:
			nextSession.Touch()
			input := []byte(msg.Content)
			err := termHandler.Write(input)
			if err != nil {
				service.SessionService.CloseSessionById(sessionId, TunnelClosed, "远程连接已关闭")
			}
		case Ping:
			err := termHandler.SendRequest()
			if err != nil {
				service.SessionService.CloseSessionById(sessionId, TunnelClosed, "远程连接已关闭")
			} else {
				_ = termHandler.SendMessageToWebSocket(dto.NewMessage(Ping, ""))
			}

		}
	}
	return err
}

func (api WebTerminalApi) SshMonitorEndpoint(c echo.Context) error {
	ws, err := UpGrader.Upgrade(c.Response().Writer, c.Request(), nil)
	if err != nil {
		return err
	}

	defer func() {
		_ = ws.Close()
	}()
	ctx := Ctx(c)

	sessionId := c.Param("id")
	s, err := repository.SessionRepository.FindById(ctx, sessionId)
	if err != nil {
		return WriteMessage(ws, dto.NewMessage(Closed, "获取会话失败"))
	}

	nextSession := session.GlobalSessionManager.GetById(sessionId)
	if nextSession == nil {
		return WriteMessage(ws, dto.NewMessage(Closed, "会话已离线"))
	}

	obId := utils.UUID()
	obSession := &session.Session{
		ID:        obId,
		Protocol:  s.Protocol,
		Mode:      s.Mode,
		WebSocket: ws,
	}
	nextSession.Observer.Add(obSession)

	for {
		_, _, err := ws.ReadMessage()
		if err != nil {
			nextSession.Observer.Del(obId)
			break
		}
	}
	return nil
}

func (api WebTerminalApi) permissionCheck(c echo.Context, assetId string) error {
	user, _ := GetCurrentAccount(c)
	if nt.TypeUser == user.Type {
		// 检测是否有访问权限 TODO
		//assetIds, err := repository.ResourceSharerRepository.FindAssetIdsByUserId(Ctx(c), user.ID)
		//if err != nil {
		//	return err
		//}
		//
		//if !utils.Contains(assetIds, assetId) {
		//	return errors.New("您没有权限访问此资产")
		//}
	}
	return nil
}

func WriteMessage(ws *websocket.Conn, msg dto.Message) error {
	message := []byte(msg.ToString())
	return ws.WriteMessage(websocket.TextMessage, message)
}

func CreateNextTerminalBySession(session model.Session) (*term.NextTerminal, error) {
	var (
		username   = session.Username
		password   = session.Password
		privateKey = session.PrivateKey
		passphrase = session.Passphrase
		ip         = session.IP
		port       = session.Port
	)
	return term.NewNextTerminal(term.AssetHostKeyID(session.AssetId), ip, port, username, password, privateKey, passphrase, 10, 10, "", "", false)
}
