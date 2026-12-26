// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"next-terminal/server/common"
	"next-terminal/server/common/guacamole"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/term"
	"os"
	"path"
	"strconv"
	"strings"

	"next-terminal/server/config"
	"next-terminal/server/global/session"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v4"
)

const (
	TunnelClosed             int = -1
	Normal                   int = 0
	NotFoundSession          int = 800
	NewTunnelError           int = 801
	ForcedDisconnect         int = 802
	AccessGatewayUnAvailable int = 803
	AccessGatewayCreateError int = 804
	AssetNotActive           int = 805
	NewSshClientError        int = 806
)

var UpGrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin:     checkWebSocketOrigin,
	Subprotocols:    []string{"guacamole"},
}

type GuacamoleApi struct {
}

func (api GuacamoleApi) Guacamole(c echo.Context) error {
	ws, err := UpGrader.Upgrade(c.Response().Writer, c.Request(), nil)
	if err != nil {
		log.Warn("升级为WebSocket协议失败", log.NamedError("err", err))
		return err
	}
	ctx := Ctx(c)
	sessionId := c.Param("id")
	// 宽、高、dpi 会写进 guacd 握手，只接受范围内的整数（原实现原样拼接，可借多字节内容注入额外指令）
	intWidth, okW := boundedInt(c.QueryParam("width"), 1, 8192)
	intHeight, okH := boundedInt(c.QueryParam("height"), 1, 8192)
	intDpi, okD := boundedInt(c.QueryParam("dpi"), 1, 600)
	if !okW || !okH || !okD {
		guacamole.Disconnect(ws, NewTunnelError, "无效的窗口尺寸")
		return nil
	}
	width, height, dpi := strconv.Itoa(intWidth), strconv.Itoa(intHeight), strconv.Itoa(intDpi)

	configuration := guacamole.NewConfiguration()

	propertyMap := repository.PropertyRepository.FindAllMap(ctx)

	configuration.SetParameter("width", width)
	configuration.SetParameter("height", height)
	configuration.SetParameter("dpi", dpi)
	s, release, err := findTunnelSession(c, sessionId)
	if err != nil {
		guacamole.Disconnect(ws, NewTunnelError, err.Error())
		return nil
	}
	defer release()
	// 连接真正建立（登记为在线会话）前失败：记下原因并清除凭证，避免未连接会话带着密码留在库里。
	live := false
	failCode, failReason := NewTunnelError, "连接未完成"
	defer func() {
		if !live {
			service.SessionService.FailUnused(sessionId, failCode, failReason)
		}
	}()
	if s.CommandFilterId != "" && s.Protocol == nt.SSH {
		failReason = "该资产启用了命令过滤，只能通过 Web 终端访问"
		guacamole.Disconnect(ws, NewTunnelError, failReason)
		return nil
	}
	api.setConfig(propertyMap, s, configuration)

	if s.AccessGatewayId != "" && s.AccessGatewayId != "-" {
		g, err := service.GatewayService.GetGatewayById(s.AccessGatewayId)
		if err != nil {
			failReason = "获取接入网关失败：" + err.Error()
			guacamole.Disconnect(ws, AccessGatewayUnAvailable, failReason)
			return nil
		}

		if g.IsRDGateway() {
			applyRDGateway(configuration, g, s.Username, s.Password)
		} else {
			defer g.CloseSshTunnel(s.ID)
			exposedIP, exposedPort, err := g.OpenSshTunnel(s.ID, s.IP, s.Port)
			if err != nil {
				failReason = "创建SSH隧道失败：" + err.Error()
				guacamole.Disconnect(ws, AccessGatewayCreateError, failReason)
				return nil
			}
			s.IP = exposedIP
			s.Port = exposedPort
		}
	}

	configuration.SetParameter("hostname", s.IP)
	configuration.SetParameter("port", strconv.Itoa(s.Port))

	// 加载资产配置的属性，优先级比全局配置的高，因此最后加载，覆盖掉全局配置
	attributes, err := repository.AssetRepository.FindAssetAttrMapByAssetId(ctx, s.AssetId)
	if err != nil {
		failReason = "获取资产属性失败：" + err.Error()
		return err
	}
	if len(attributes) > 0 {
		api.setAssetConfig(attributes, s, configuration)
	}
	if configuration.Protocol == nt.RDP {
		// 经 SSH 隧道时 s.IP/s.Port 已换成隧道入口，协商的就是目标服务器
		security, err := prepareRdpVerify(ctx, s.AssetId, net.JoinHostPort(s.IP, strconv.Itoa(s.Port)),
			configuration.GetParameter("gateway-hostname") != "", attributes)
		if err != nil {
			failReason = err.Error()
			guacamole.Disconnect(ws, NewTunnelError, failReason)
			return nil
		}
		applyRdpCertPolicy(attributes, security, configuration)
	}
	// 授权策略最后应用：资产属性不能放开策略禁止的文件传输与剪贴板
	applySessionPolicy(s, configuration)
	for name := range configuration.Parameters {
		// 替换数据库空格字符串占位符为真正的空格
		if configuration.Parameters[name] == "-" {
			configuration.Parameters[name] = ""
		}
	}

	// 图形化 SSH：先由 Bastion 连接目标并校验主机密钥（首次连接时记录），通过后才让 guacd 连接；
	// 并把记录的密钥交给 guacd 校验它自己的连接（原实现 guacd 不校验，且在 Bastion 校验之前就已把密码发给目标）
	var sshTerminal *term.NextTerminal
	if configuration.Protocol == nt.SSH {
		sshTerminal, err = CreateNextTerminalBySession(s)
		if err != nil {
			failCode, failReason = NewSshClientError, "建立SSH客户端失败: "+err.Error()
			guacamole.Disconnect(ws, NewSshClientError, failReason)
			log.Debug("建立 ssh 客户端失败", log.String("sessionId", sessionId), log.NamedError("err", err))
			return nil
		}
		if hostKey := service.KnownHostService.GuacdHostKey(term.AssetHostKeyID(s.AssetId), s.IP, s.Port); hostKey != "" {
			configuration.SetParameter("host-key", hostKey)
		}
	}

	addr := config.GlobalCfg.Guacd.Hostname + ":" + strconv.Itoa(config.GlobalCfg.Guacd.Port)
	asset := fmt.Sprintf("%s:%s", configuration.GetParameter("hostname"), configuration.GetParameter("port"))
	log.Debug("新建 guacd 会话", log.String("sessionId", sessionId), log.String("addr", addr), log.String("asset", asset))

	guacdTunnel, err := guacamole.NewTunnel(addr, configuration)
	if err != nil {
		if sshTerminal != nil {
			sshTerminal.Close()
		}
		failReason = err.Error()
		guacamole.Disconnect(ws, NewTunnelError, failReason)
		log.Error("建立连接失败", log.String("sessionId", sessionId), log.NamedError("err", err))
		return nil
	}

	nextSession := &session.Session{
		ID:          sessionId,
		Protocol:    s.Protocol,
		Mode:        s.Mode,
		WebSocket:   ws,
		GuacdTunnel: guacdTunnel,
	}

	if sshTerminal != nil {
		nextSession.NextTerminal = sshTerminal
	}

	recording := configuration.GetParameter(guacamole.RecordingPath)
	// guacd 握手完成不等于连上了目标（目标不可达时 guacd 之后只回 error），收到第一帧画面才登记为已连接，
	// 见 guacStart。整个过程都持有 findTunnelSession 的认领，取消接口删不掉这个会话。
	// 登记不依赖客户端调用 /connect，否则拦截该请求的会话会被当作未建立而删除审计记录。
	start := newGuacStart(func() bool {
		sess := model.Session{
			ConnectionId:  guacdTunnel.UUID,
			Width:         intWidth,
			Height:        intHeight,
			Status:        nt.Connected,
			ConnectedTime: common.NowJsonTime(),
			Recording:     recording,
		}
		if sess.Recording == "" {
			// 未录屏时无需审计
			sess.Reviewed = true
		}
		marked, err := repository.SessionRepository.MarkConnected(ctx, sessionId, &sess)
		if err != nil || !marked {
			log.Warn("登记会话为已连接失败", log.String("sessionId", sessionId), log.NamedError("err", err))
			return false
		}
		log.Debug("新建会话成功", log.String("sessionId", sessionId))
		service.SessionService.NoteAssetAccess(s.AssetId)
		nextSession.Observer = session.NewObserver(sessionId)
		session.GlobalSessionManager.Add(nextSession)
		return true
	})

	guacamoleHandler := NewGuacamoleHandler(nextSession, guacdTunnel, start)
	guacamoleHandler.Start()
	defer guacamoleHandler.Stop()

	// finish 连接结束：连上过的按原来的方式关闭在线会话；没连上的记为失败（由上面的 defer 调用 FailUnused），
	// 并清理不会再被引用的录像文件和 SSH 连接
	finish := func(liveCode int, liveReason string) {
		wasLive, code, reason := start.end(NewTunnelError)
		if wasLive {
			live = true
			service.SessionService.CloseSessionById(sessionId, liveCode, liveReason)
			return
		}
		failCode, failReason = code, reason
		if nextSession.NextTerminal != nil {
			nextSession.NextTerminal.Close()
		}
		// 只删本会话自己的录像目录（setConfig 设为 录像根目录/会话ID），路径不符时宁可留下文件也不递归删除
		if recording != "" && recording == path.Join(config.GlobalCfg.Guacd.Recording, sessionId) {
			_ = os.RemoveAll(recording)
		}
		log.Debug("guacd 连接未建立", log.String("sessionId", sessionId), log.Int("code", code), log.String("reason", reason))
	}

	for {
		_, message, err := ws.ReadMessage()
		if err != nil {
			log.Debug("WebSocket已关闭", log.String("sessionId", sessionId), log.NamedError("err", err))
			// guacdTunnel.Read() 会阻塞，所以要先把guacdTunnel客户端关闭，才能退出Guacd循环
			_ = guacdTunnel.Close()
			finish(Normal, "用户正常退出")
			return nil
		}
		// 只有键盘和鼠标算用户活动（sync、nop 是客户端自动发送的）
		if bytes.Contains(message, []byte("3.key,")) || bytes.Contains(message, []byte("5.mouse,")) {
			nextSession.Touch()
		}
		_, err = guacdTunnel.WriteAndFlush(message)
		if err != nil {
			_ = guacdTunnel.Close()
			finish(TunnelClosed, "远程连接已关闭")
			return nil
		}
	}
}

func (api GuacamoleApi) setAssetConfig(attributes map[string]string, s model.Session, configuration *guacamole.Configuration) {
	for key, value := range attributes {
		if guacamole.DrivePath == key {
			// 忽略该参数
			continue
		}
		if guacamole.EnableDrive == key && value == "true" {
			storageId := attributes[guacamole.DrivePath]
			if storageId == "" || storageId == "-" {
				// 默认空间ID和用户ID相同
				storageId = s.Creator
			}
			if !service.StorageService.ValidDriveId(context.Background(), storageId) {
				log.Warn("忽略无效的映射空间", log.String("assetId", s.AssetId), log.String("drivePath", storageId))
				continue
			}
			realPath := path.Join(service.StorageService.GetBaseDrivePath(), storageId)
			configuration.SetParameter(guacamole.EnableDrive, "true")
			configuration.SetParameter(guacamole.DriveName, "Filesystem")
			configuration.SetParameter(guacamole.DrivePath, realPath)
		} else {
			configuration.SetParameter(key, value)
		}
	}
}

func (api GuacamoleApi) GuacamoleMonitor(c echo.Context) error {
	ws, err := UpGrader.Upgrade(c.Response().Writer, c.Request(), nil)
	if err != nil {
		log.Warn("升级为WebSocket协议失败", log.NamedError("err", err))
		return err
	}
	ctx := Ctx(c)
	sessionId := c.Param("id")

	s, err := repository.SessionRepository.FindById(ctx, sessionId)
	if err != nil {
		return err
	}
	if s.Status != nt.Connected {
		guacamole.Disconnect(ws, AssetNotActive, "会话离线")
		return nil
	}
	connectionId := s.ConnectionId
	configuration := guacamole.NewConfiguration()
	configuration.ConnectionID = connectionId
	sessionId = s.ID
	configuration.SetParameter("width", strconv.Itoa(s.Width))
	configuration.SetParameter("height", strconv.Itoa(s.Height))
	configuration.SetParameter("dpi", "96")
	configuration.SetReadOnlyMode()

	addr := config.GlobalCfg.Guacd.Hostname + ":" + strconv.Itoa(config.GlobalCfg.Guacd.Port)

	guacdTunnel, err := guacamole.NewTunnel(addr, configuration)
	if err != nil {
		guacamole.Disconnect(ws, NewTunnelError, err.Error())
		return err
	}

	nextSession := &session.Session{
		ID:          sessionId,
		Protocol:    s.Protocol,
		Mode:        s.Mode,
		WebSocket:   ws,
		GuacdTunnel: guacdTunnel,
	}

	// 要监控会话
	forObsSession := session.GlobalSessionManager.GetById(sessionId)
	if forObsSession == nil {
		_ = guacdTunnel.Close()
		guacamole.Disconnect(ws, NotFoundSession, "获取会话失败")
		return nil
	}
	nextSession.ID = utils.UUID()
	forObsSession.Observer.Add(nextSession)

	guacamoleHandler := NewGuacamoleHandler(nextSession, guacdTunnel, nil)
	guacamoleHandler.Start()
	defer guacamoleHandler.Stop()

	for {
		_, message, err := ws.ReadMessage()
		if err != nil {
			// guacdTunnel.Read() 会阻塞，所以要先把guacdTunnel客户端关闭，才能退出Guacd循环
			_ = guacdTunnel.Close()

			observerId := nextSession.ID
			forObsSession.Observer.Del(observerId)
			return nil
		}
		_, err = guacdTunnel.WriteAndFlush(message)
		if err != nil {
			// 只结束本次监控；原实现会断开被监控用户的会话
			_ = guacdTunnel.Close()
			forObsSession.Observer.Del(nextSession.ID)
			return nil
		}
	}
}

func (api GuacamoleApi) setConfig(propertyMap map[string]string, s model.Session, configuration *guacamole.Configuration) {
	if propertyMap[guacamole.EnableRecording] == "true" {
		configuration.SetParameter(guacamole.RecordingPath, path.Join(config.GlobalCfg.Guacd.Recording, s.ID))
		configuration.SetParameter(guacamole.CreateRecordingPath, "true")
	} else {
		configuration.SetParameter(guacamole.RecordingPath, "")
	}

	configuration.Protocol = s.Protocol
	switch configuration.Protocol {
	case "rdp":
		configuration.SetParameter("username", s.Username)
		configuration.SetParameter("password", s.Password)

		configuration.SetParameter("security", "any")
		configuration.SetParameter("ignore-cert", "true")
		configuration.SetParameter("create-drive-path", "true")
		configuration.SetParameter("resize-method", "reconnect")
		configuration.SetParameter(guacamole.EnableWallpaper, propertyMap[guacamole.EnableWallpaper])
		configuration.SetParameter(guacamole.EnableTheming, propertyMap[guacamole.EnableTheming])
		configuration.SetParameter(guacamole.EnableFontSmoothing, propertyMap[guacamole.EnableFontSmoothing])
		configuration.SetParameter(guacamole.EnableFullWindowDrag, propertyMap[guacamole.EnableFullWindowDrag])
		configuration.SetParameter(guacamole.EnableDesktopComposition, propertyMap[guacamole.EnableDesktopComposition])
		configuration.SetParameter(guacamole.EnableMenuAnimations, propertyMap[guacamole.EnableMenuAnimations])
		configuration.SetParameter(guacamole.DisableBitmapCaching, propertyMap[guacamole.DisableBitmapCaching])
		configuration.SetParameter(guacamole.DisableOffscreenCaching, propertyMap[guacamole.DisableOffscreenCaching])
		configuration.SetParameter(guacamole.ColorDepth, propertyMap[guacamole.ColorDepth])
		configuration.SetParameter(guacamole.ForceLossless, propertyMap[guacamole.ForceLossless])
		configuration.SetParameter(guacamole.PreConnectionId, propertyMap[guacamole.PreConnectionId])
		configuration.SetParameter(guacamole.PreConnectionBlob, propertyMap[guacamole.PreConnectionBlob])
	case "ssh":
		if len(s.PrivateKey) > 0 && s.PrivateKey != "-" {
			configuration.SetParameter("username", s.Username)
			configuration.SetParameter("private-key", s.PrivateKey)
			configuration.SetParameter("passphrase", s.Passphrase)
		} else {
			configuration.SetParameter("username", s.Username)
			configuration.SetParameter("password", s.Password)
		}

		configuration.SetParameter(guacamole.FontSize, propertyMap[guacamole.FontSize])
		configuration.SetParameter(guacamole.FontName, propertyMap[guacamole.FontName])
		configuration.SetParameter(guacamole.ColorScheme, propertyMap[guacamole.ColorScheme])
		configuration.SetParameter(guacamole.Backspace, propertyMap[guacamole.Backspace])
		configuration.SetParameter(guacamole.TerminalType, propertyMap[guacamole.TerminalType])
	case "vnc":
		configuration.SetParameter("username", s.Username)
		configuration.SetParameter("password", s.Password)
	case "telnet":
		configuration.SetParameter("username", s.Username)
		configuration.SetParameter("password", s.Password)

		configuration.SetParameter(guacamole.FontSize, propertyMap[guacamole.FontSize])
		configuration.SetParameter(guacamole.FontName, propertyMap[guacamole.FontName])
		configuration.SetParameter(guacamole.ColorScheme, propertyMap[guacamole.ColorScheme])
		configuration.SetParameter(guacamole.Backspace, propertyMap[guacamole.Backspace])
		configuration.SetParameter(guacamole.TerminalType, propertyMap[guacamole.TerminalType])
	case "kubernetes":
		configuration.SetParameter(guacamole.FontSize, propertyMap[guacamole.FontSize])
		configuration.SetParameter(guacamole.FontName, propertyMap[guacamole.FontName])
		configuration.SetParameter(guacamole.ColorScheme, propertyMap[guacamole.ColorScheme])
		configuration.SetParameter(guacamole.Backspace, propertyMap[guacamole.Backspace])
		configuration.SetParameter(guacamole.TerminalType, propertyMap[guacamole.TerminalType])
	default:

	}
}

// applySessionPolicy 把授权策略的文件传输、剪贴板开关交给 guacd 执行，不只依赖我们自己的文件接口和前端：
//   - disable-upload / disable-download：RDP 磁盘映射（enable-drive）的上传、下载（guacd 1.5+）
//   - sftp-disable-upload / sftp-disable-download：guacd 自带的 SFTP（RDP、VNC、SSH 的 enable-sftp）
//   - disable-copy / disable-paste：剪贴板（guacd 1.5+）
//
// 上传、下载与文件接口（api/session.go）一致，只有 "1" 表示允许；剪贴板沿用原来的判断，"0" 表示禁止。
// 在资产属性之后调用：资产属性里的同名参数不能放开策略禁止的操作
func applySessionPolicy(s model.Session, configuration *guacamole.Configuration) {
	if s.Upload != "1" {
		configuration.SetParameter(guacamole.DisableUpload, "true")
		configuration.SetParameter(guacamole.SftpDisableUpload, "true")
	}
	if s.Download != "1" {
		configuration.SetParameter(guacamole.DisableDownload, "true")
		configuration.SetParameter(guacamole.SftpDisableDownload, "true")
	}
	if s.Copy == "0" {
		configuration.SetParameter(guacamole.DisableCopy, "true")
	}
	if s.Paste == "0" {
		configuration.SetParameter(guacamole.DisablePaste, "true")
	}
}

// applyRdpCertPolicy RDP 证书校验默认关闭（ignore-cert=true，与历史行为一致：Windows 默认使用自签名证书）。
// 资产打开「校验服务器证书」后：填写了证书指纹（或首次连接时记录的指纹，见 rdp_cert.go）时只信任这些证书；
// 没有指纹时按 guacd 容器信任的 CA 校验。
//
// security 是 prepareRdpVerify 选出的安全协议：校验证书时只会是 nla / tls / nla-ext，绝不下发 any 或 rdp
// （旧的 RDP 安全层不执行证书校验）。不校验时与历史行为一致，为 any，资产属性 security 不生效
func applyRdpCertPolicy(attributes map[string]string, security string, configuration *guacamole.Configuration) {
	delete(configuration.Parameters, guacamole.VerifyCert)
	// cert-tofu 是 Bastion 自己的属性：不能交给 guacd，否则它会启用把指纹记在容器里的同名功能
	delete(configuration.Parameters, guacamole.CertTofu)
	if attributes[guacamole.VerifyCert] != "true" {
		configuration.SetParameter(guacamole.Security, "any")
		configuration.SetParameter(guacamole.IgnoreCert, "true")
		delete(configuration.Parameters, guacamole.CertFingerprints)
		return
	}
	if !rdpVerifySecurity[security] {
		security = "nla"
	}
	configuration.SetParameter(guacamole.Security, security)
	configuration.SetParameter(guacamole.IgnoreCert, "false")
	fp := strings.TrimSpace(attributes[guacamole.CertFingerprints])
	if fp == "" || fp == "-" {
		delete(configuration.Parameters, guacamole.CertFingerprints)
		return
	}
	configuration.SetParameter(guacamole.CertFingerprints, normalizeCertFingerprints(fp))
}

// normalizeCertFingerprints 把常见写法统一成 guacd（FreeRDP）比对的格式「sha256:ab:cd:…」：
// 接受 openssl x509 -fingerprint 的输出（「sha256 Fingerprint=AB:CD:…」）、大写、不带冒号或不带算法前缀（按长度判断 sha1 / sha256）
func normalizeCertFingerprints(s string) string {
	var out []string
	for _, item := range strings.Split(s, ",") {
		item = strings.ToLower(strings.TrimSpace(item))
		if item == "" {
			continue
		}
		algo := ""
		if i := strings.Index(item, "fingerprint="); i >= 0 {
			algo = strings.TrimSpace(item[:i])
			item = item[i+len("fingerprint="):]
		} else if a, rest, ok := strings.Cut(item, ":"); ok && (a == "sha1" || a == "sha256" || a == "sha384" || a == "sha512") {
			algo, item = a, rest
		}
		hex := strings.ReplaceAll(strings.TrimSpace(item), ":", "")
		if algo == "" {
			switch len(hex) {
			case 40:
				algo = "sha1"
			default:
				algo = "sha256"
			}
		}
		var pairs []string
		for i := 0; i+2 <= len(hex); i += 2 {
			pairs = append(pairs, hex[i:i+2])
		}
		out = append(out, algo+":"+strings.Join(pairs, ":"))
	}
	return strings.Join(out, ",")
}

// boundedInt 解析 [min, max] 范围内的十进制整数
func boundedInt(s string, min, max int) (int, bool) {
	n, err := strconv.Atoi(s)
	if err != nil || n < min || n > max {
		return 0, false
	}
	return n, true
}
