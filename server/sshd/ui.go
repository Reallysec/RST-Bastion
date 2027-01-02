// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package sshd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"next-terminal/server/api"
	"next-terminal/server/branding"
	"next-terminal/server/common"
	"next-terminal/server/common/guacamole"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/common/term"
	"next-terminal/server/config"
	"next-terminal/server/global/session"
	"next-terminal/server/i18n"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/gliderlabs/ssh"
	"github.com/manifoldco/promptui"
	gossh "golang.org/x/crypto/ssh"
)

type Gui struct {
}

func (gui Gui) MainUI(sess ssh.Session, user model.User) {
	if name := directAssetOf(sess.Context()); name != "" {
		gui.directConnect(sess, user, name)
		return
	}
	prompt := promptui.Select{
		Label:  i18n.Tf("欢迎使用 %s，请选择您要使用的功能", branding.Name),
		Items:  []string{i18n.T("我的资产"), i18n.T("退出系统")},
		Stdin:  sess,
		Stdout: sess,
	}

MainLoop:
	for {
		choice, _, err := prompt.Run()
		if err != nil {
			fmt.Printf("Prompt failed %v\n", err)
			return
		}
		switch choice {
		case 0:
			ctx, ok := gui.chooseOrg(sess, &user)
			if !ok {
				continue
			}
			gui.AssetUI(sess, user, ctx)
		case 1:
			break MainLoop
		}
	}
}

// AssetUI 列出 ctx 所在组织内用户可接入的资产
func (gui Gui) AssetUI(sess ssh.Session, user model.User, ctx context.Context) {
	assets, err := service.WorkerService.FindMyAsset(ctx, "", nt.SSH, "", user.ID, "", "")
	if err != nil {
		return
	}
	sortAssetsByName(assets)

	for i := range assets {
		assets[i].IP = ""
		assets[i].Port = 0
	}

	quitItem := model.AssetForPage{ID: "quit", Name: i18n.T("返回上级菜单"), Description: i18n.T("这里是返回上级菜单的选项")}
	assets = append([]model.AssetForPage{quitItem}, assets...)

	templates := &promptui.SelectTemplates{
		Label:    "{{ . }}?",
		Active:   "\U0001F336  {{ .Name | cyan }}",
		Inactive: "  {{ .Name | cyan }}",
		Selected: "\U0001F336  {{ .Name | red | cyan }}",
		Details: fmt.Sprintf(`
--------- %s ----------
{{ %q | faint }}	{{ .Name }}
{{ %q | faint }}	{{ .Tags }}
{{ %q | faint }}	{{ .Description }}
`, i18n.T("详细信息"), i18n.T("名称:"), i18n.T("标签:"), i18n.T("备注:")),
	}

	searcher := func(input string, index int) bool {
		asset := assets[index]
		name := strings.Replace(strings.ToLower(asset.Name), " ", "", -1)
		input = strings.Replace(strings.ToLower(input), " ", "", -1)

		return strings.Contains(name, input)
	}

	prompt := promptui.Select{
		Label:     i18n.T("请选择您要访问的资产"),
		Items:     assets,
		Templates: templates,
		Size:      assetMenuSize,
		Searcher:  searcher,
		Stdin:     sess,
		Stdout:    sess,
	}

AssetUILoop:
	for {
		i, _, err := prompt.Run()
		if err != nil {
			fmt.Printf("Prompt failed %v\n", err)
			return
		}
		chosen := assets[i].ID

		switch chosen {
		case "quit":
			break AssetUILoop
		default:
			if err := gui.createSession(ctx, sess, chosen, user.ID); err != nil {
				_, _ = io.WriteString(sess, i18n.Msg(err.Error())+"\r\n")
				return
			}
		}
	}
}

func (gui Gui) createSession(ctx context.Context, sess ssh.Session, assetId, creator string) (err error) {
	if err := service.CheckRecordingDisk(); err != nil {
		return err
	}
	asset, err := repository.AssetRepository.FindById(ctx, assetId)
	if err != nil {
		return err
	}

	// 按 ":" 切分会把 IPv6 地址截断
	ClientIP := remoteHost(sess.RemoteAddr())

	// 与网页接入一致：非自己的资产需要资产授权，并带上授权绑定的命令过滤器
	commandFilterId := ""
	user, err := repository.UserRepository.FindById(ctx, creator)
	if err != nil {
		return err
	}
	// 与网页接入一致：创建者没有「资产接入」权限时也需要资产授权
	var candidates []model.Authorised
	limited := !service.UserService.CanAccessAllAssets(ctx, &user)
	if limited {
		candidates, err = service.AuthorisedService.AuthorisedCandidates(ctx, creator, assetId)
		if err != nil {
			return err
		}
		if len(candidates) == 0 {
			return errors.New(i18n.T("您没有权限访问此资产"))
		}
	}

	// 资产有多个可用账号时让用户选择（按授权过滤）
	options, err := service.AssetAccountService.Options(ctx, &user, &asset)
	if err != nil {
		return err
	}
	if len(options) == 0 {
		return errors.New(i18n.T("您在该资产上没有可用的账号"))
	}
	chosen := options[0]
	if len(options) > 1 {
		for i := range options {
			options[i].Name = i18n.Msg(options[i].Name) // 「默认账号」
		}
		prompt := promptui.Select{
			Label: i18n.T("请选择登录账号"),
			Items: options,
			Templates: &promptui.SelectTemplates{
				Label:    "{{ . }}?",
				Active:   "\U0001F336  {{ .Name | cyan }} ({{ .Username }})",
				Inactive: "  {{ .Name | cyan }} ({{ .Username }})",
				Selected: "\U0001F336  {{ .Name | red | cyan }} ({{ .Username }})",
			},
			Stdin:  sess,
			Stdout: sess,
		}
		i, _, err := prompt.Run()
		if err != nil {
			return err
		}
		chosen = options[i]
	}
	login, err := service.AssetAccountService.Resolve(ctx, &asset, chosen.ID)
	if err != nil {
		return err
	}
	// 按选定的账号确定适用的授权及其命令过滤器
	if limited {
		authorised := service.PickAuthorised(candidates, login.Username)
		if authorised == nil {
			return errors.New(i18n.T("您没有权限访问此资产"))
		}
		commandFilterId = authorised.CommandFilterId
	}

	s := &model.Session{
		ID:              utils.UUID(),
		AssetId:         asset.ID,
		AccountId:       login.AccountId,
		Username:        login.Username,
		Password:        login.Password,
		PrivateKey:      login.PrivateKey,
		Passphrase:      login.Passphrase,
		Protocol:        asset.Protocol,
		IP:              asset.IP,
		Port:            asset.Port,
		Status:          nt.NoConnect,
		Creator:         creator,
		ClientIP:        ClientIP,
		Mode:            nt.Terminal,
		Upload:          "0",
		Download:        "0",
		Delete:          "0",
		Rename:          "0",
		StorageId:       "",
		AccessGatewayId: asset.AccessGatewayId,
	}
	s.ConnectedTime = common.NowJsonTime()
	s.CommandFilterId = commandFilterId

	if err := repository.SessionRepository.Create(ctx, s); err != nil {
		return err
	}

	return gui.handleAccessAsset(sess, s.ID)
}

func (gui Gui) handleAccessAsset(sess ssh.Session, sessionId string) (err error) {
	// 已连上之后由窗口关闭协程结束会话；此前失败的尝试记为断开，不把密码留在未连接记录里
	live := false
	owned := false
	defer func() {
		// 没抢到认领时不能把对方的未连接会话标成失败，否则正在建立的隧道会被这里拆掉。
		if owned && !live && err != nil {
			service.SessionService.FailUnused(sessionId, api.NewSshClientError, err.Error())
		}
	}()
	// 先认领再解密。否则创建者可以在解密后、写入已连接前取消会话，留下没有数据库记录的连接。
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
			return errors.New(i18n.Msg("获取接入网关失败：" + err.Error()))
		}

		defer g.CloseSshTunnel(s.ID)
		exposedIP, exposedPort, err := g.OpenSshTunnel(s.ID, ip, port)
		if err != nil {
			return errors.New(i18n.Msg("开启SSH隧道失败：" + err.Error()))
		}
		ip = exposedIP
		port = exposedPort
	}

	pty, winCh, isPty := (sess).Pty()
	if !isPty {
		return errors.New("No PTY requested.\n")
	}

	recording := ""
	property, err := repository.PropertyRepository.FindByName(context.TODO(), guacamole.EnableRecording)
	if err == nil && property.Value == "true" {
		recording = path.Join(config.GlobalCfg.Guacd.Recording, sessionId, "recording.cast")
	}

	nextTerminal, err := term.NewNextTerminal(term.AssetHostKeyID(s.AssetId), ip, port, username, password, privateKey, passphrase, pty.Window.Height, pty.Window.Width, recording, pty.Term, false)
	if err != nil {
		return err
	}
	sshSession := nextTerminal.SshSession

	guard, err := service.CommandFilterService.LoadCommandGuard(s.CommandFilterId)
	if err != nil {
		nextTerminal.Close()
		return err
	}
	// 命令记在提交它的用户名下（共享会话中可能是加入者，见 Writer.Read）
	recorder := service.SessionCommandService.NewRecorder(sessionId, s.Creator, s.AssetId, pty.Window.Width)
	writer := NewWriter(sessionId, sess, nextTerminal, recorder, guard, s.Creator, s.AssetId)
	defer service.SessionCommandService.ForgetSession(sessionId)
	defer writer.Close()

	sshSession.Stdout = writer
	sshSession.Stdin = writer
	sshSession.Stderr = writer

	if err := nextTerminal.RequestPty(pty.Term, pty.Window.Height, pty.Window.Width); err != nil {
		nextTerminal.Close()
		return err
	}

	if err := nextTerminal.Shell(); err != nil {
		nextTerminal.Close()
		return err
	}

	// ==== 修改数据库中的会话状态为已连接 ====
	sessionForUpdate := model.Session{}
	sessionForUpdate.ID = sessionId
	sessionForUpdate.Status = nt.Connected
	sessionForUpdate.Recording = recording
	sessionForUpdate.ConnectedTime = common.NowJsonTime()

	if sessionForUpdate.Recording == "" {
		// 未录屏时无需审计
		sessionForUpdate.Reviewed = true
	}

	marked, err := repository.SessionRepository.MarkConnected(orgctx.Background(), sessionId, &sessionForUpdate)
	if err != nil {
		nextTerminal.Close()
		return err
	}
	if !marked {
		nextTerminal.Close()
		return errors.New(i18n.Msg("会话已取消"))
	}
	service.SessionService.NoteAssetAccess(s.AssetId)
	// ==== 修改数据库中的会话状态为已连接 ====

	nextSession := &session.Session{
		ID:           s.ID,
		Protocol:     s.Protocol,
		Mode:         s.Mode,
		NextTerminal: nextTerminal,
		Observer:     session.NewObserver(s.ID),
	}
	service.SessionService.Register(nextSession)
	live = true
	// 会话共享：有操作权的加入者经由同一个入口输入
	nextSession.SetInput(writer.Inject)
	api.NotifyShareResize(nextSession, pty.Window.Width, pty.Window.Height)
	defer api.ForgetShareTermSize(sessionId)

	go func() {
		log.Debug("开启窗口大小监控...")
		for win := range winCh {
			recorder.Resize(win.Width)
			_ = sshSession.WindowChange(win.Height, win.Width)
			api.NotifyShareResize(nextSession, win.Width, win.Height)
		}
		log.Debug("退出窗口大小监控")
		// ==== 修改数据库中的会话状态为已断开,修复用户直接关闭窗口时会话状态不正确的问题 ====
		service.SessionService.CloseSessionById(sessionId, api.Normal, "用户正常退出")
		// ==== 修改数据库中的会话状态为已断开,修复用户直接关闭窗口时会话状态不正确的问题 ====
	}()

	code, reason := shellEnd(sshSession.Wait(), sess.Context().Done())
	// 管理员断开、授权失效等已在关闭会话时，这里不会覆盖其原因
	service.SessionService.CloseSessionById(sessionId, code, reason)
	return closedReason(sessionId)
}

// shellEnd 远端 shell 结束时的结束码与原因。最后一条命令返回非零时 Wait 也返回错误，仍是正常退出；
// 没有收到退出状态且用户仍在线，说明到资产的连接断了
func shellEnd(err error, userGone <-chan struct{}) (int, string) {
	var missing *gossh.ExitMissingError
	if errors.As(err, &missing) {
		select {
		case <-userGone:
		case <-time.After(200 * time.Millisecond):
			return api.TunnelClosed, "远程连接已关闭"
		}
	}
	return api.Normal, "用户正常退出"
}

// closedReason 会话不是正常退出时返回记录的断开原因，用来告诉终端里的用户。
// 由别处关闭时先断开连接、后写记录，稍等它写入
func closedReason(sessionId string) error {
	for range 20 {
		s, err := repository.SessionRepository.FindById(orgctx.Background(), sessionId)
		if err != nil {
			return nil
		}
		if s.Status == nt.Disconnected {
			if s.Code == api.Normal || s.Message == "" {
				return nil
			}
			return errors.New(s.Message)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil
}

// loginReview 登录策略要求审批时在终端里等待审批人处理，返回能否继续登录及记入登录日志的说明；由企业版登记。
// 没有登记时不需要审批
var loginReview = func(_ ssh.Session, user model.User, remoteAddr string) (bool, string) {
	service.WarnLoginReviewSkipped(&user, remoteAddr)
	return true, ""
}

// defaultOrgCtx 用户默认组织的作用域（公钥直连资产时使用）
func (gui Gui) defaultOrgCtx(user *model.User) context.Context {
	return orgctx.WithOrg(context.Background(), service.OrgService.DefaultOrgOf(user))
}

// chooseOrg 用户属于多个组织时先选择组织，只有一个时直接使用（docs/MULTI_ORG.md）
func (gui Gui) chooseOrg(sess ssh.Session, user *model.User) (context.Context, bool) {
	orgs, err := service.OrgService.OrgsFor(user)
	if err != nil || len(orgs) <= 1 || !service.MultiOrgEnabled() {
		return gui.defaultOrgCtx(user), true
	}
	names := make([]string, 0, len(orgs)+1)
	for _, o := range orgs {
		names = append(names, o.Name)
	}
	names = append(names, i18n.T("返回上级菜单"))
	prompt := promptui.Select{Label: i18n.T("请选择组织"), Items: names, Stdin: sess, Stdout: sess}
	i, _, err := prompt.Run()
	if err != nil || i >= len(orgs) {
		return nil, false
	}
	return orgctx.WithOrg(context.Background(), orgs[i].ID), true
}
