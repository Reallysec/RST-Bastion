// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"fmt"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"os"
	"path"
	"strconv"
	"sync"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/common/guacamole"
	"next-terminal/server/config"

	"next-terminal/server/env"
	"next-terminal/server/global/session"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"

	"github.com/shirou/gopsutil/v3/disk"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

var SessionService = new(sessionService)

type sessionService struct {
	baseService
}

func (service sessionService) FixSessionState() error {
	sessions, err := repository.SessionRepository.FindByStatus(orgctx.Background(), nt.Connected)
	if err != nil {
		return err
	}

	if len(sessions) > 0 {
		for i := range sessions {
			s := model.Session{
				Status:           nt.Disconnected,
				DisconnectedTime: common.NowJsonTime(),
			}

			if err := repository.SessionRepository.UpdateById(orgctx.Background(), &s, sessions[i].ID); err == nil {
				ended := sessions[i]
				ended.DisconnectedTime, ended.Message = s.DisconnectedTime, "服务重启"
				repository.AuditOutboxRepository.AddSessionEnd(orgctx.Background(), ended)
			}
		}
	}
	return nil
}

func (service sessionService) EmptyPassword() error {
	return repository.SessionRepository.EmptyPassword(orgctx.Background())
}

func (service sessionService) ClearOfflineSession(ctx context.Context) error {
	sessions, err := repository.SessionRepository.FindByStatus(ctx, nt.Disconnected)
	if err != nil {
		return err
	}
	sessionIds := make([]string, 0)
	for i := range sessions {
		sessionIds = append(sessionIds, sessions[i].ID)
	}
	return service.DeleteByIds(ctx, sessionIds)
}

func (service sessionService) DeleteByIds(c context.Context, sessionIds []string) error {
	// 会话 ID 会拼进录像目录后 RemoveAll：空串会删掉整个录像目录，".." 会删掉其上级的数据目录
	for _, id := range sessionIds {
		if _, err := uuid.Parse(id); err != nil {
			return errors.New("会话 ID 不合法")
		}
	}
	recordingPath := config.GlobalCfg.Guacd.Recording
	for i := range sessionIds {
		// 先在当前组织内确认会话存在，再删除录像文件：命令记录等按会话 ID 删除
		if _, err := repository.SessionRepository.FindById(c, sessionIds[i]); err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				continue
			}
			return err
		}
		if err := os.RemoveAll(path.Join(recordingPath, sessionIds[i])); err != nil {
			return err
		}
		if err := repository.SessionRepository.DeleteById(c, sessionIds[i]); err != nil {
			return err
		}
		if err := repository.SessionCommandRepository.DeleteBySessionId(c, sessionIds[i]); err != nil {
			return err
		}
		if err := repository.DbStatementRepository.DeleteBySessionId(c, sessionIds[i]); err != nil {
			return err
		}
		if err := repository.SessionShareRepository.DeleteBySessionId(c, sessionIds[i]); err != nil {
			return err
		}
		// 对象存储中的录像随会话删除（保留策略同样作用于远端）
		RecordingStorageService.OnSessionDeleted(sessionIds[i])
	}
	return nil
}

func (service sessionService) ReviewedAll(ctx context.Context) error {
	sessions, err := repository.SessionRepository.FindAllUnReviewed(ctx)
	if err != nil {
		return err
	}
	var sessionIds = make([]string, 0)
	total := len(sessions)
	for i := range sessions {
		sessionIds = append(sessionIds, sessions[i].ID)
		if i >= 100 && i%100 == 0 {
			if err := repository.SessionRepository.UpdateReadByIds(ctx, true, sessionIds); err != nil {
				return err
			}
			sessionIds = nil
		} else {
			if i == total-1 {
				if err := repository.SessionRepository.UpdateReadByIds(ctx, true, sessionIds); err != nil {
					return err
				}
			}
		}

	}
	return nil
}

var mutex sync.Mutex

// Register 把刚标为已连接（MarkConnected）的会话登记到会话管理器，建立会话的各处都用它，不要直接调用 Add。
// 标为已连接之后、登记之前会话可能已被断开（强制断开、授权失效）：那次关闭在管理器里找不到它，只改了数据库。
// 因此登记后再核对一次，已被断开时补上关闭。另开协程：调用方可能持有关闭时要等待的锁
func (service sessionService) Register(s *session.Session) {
	session.GlobalSessionManager.Add(s)
	// 先看是否正在关闭再读数据库：关闭先登记“正在关闭”，写完数据库才取消
	if !session.GlobalSessionManager.IsClosing(s.ID) {
		if cur, err := repository.SessionRepository.FindById(orgctx.Background(), s.ID); err == nil && cur.Status == nt.Connected {
			return
		}
	}
	go service.CloseSessionById(s.ID, 802, "会话已断开")
}

func (service sessionService) CloseSessionById(sessionId string, code int, reason string) {
	// 全局锁只用于取出会话；写关闭通知、更新数据库（含重试）都在锁外，避免一个会话卡住全部会话的关闭。
	// 关闭期间登记为“正在关闭”：会话已不在管理器里但断开状态还没写入，遗留会话清理不能抢先改写断开原因
	session.GlobalSessionManager.MarkClosing(sessionId)
	defer session.GlobalSessionManager.DoneClosing(sessionId)
	mutex.Lock()
	nextSession := session.GlobalSessionManager.Take(sessionId)
	mutex.Unlock()
	if nextSession != nil {
		log.Debug("会话关闭", log.String("会话ID", sessionId), log.String("原因", reason))
		// 观察者是异步写（不阻塞），先通知它们，再写给会话本身
		if nextSession.Observer != nil {
			nextSession.Observer.Range(func(key string, ob *session.Session) {
				service.WriteCloseMessage(ob, ob.Mode, code, reason)
				log.Debug("强制踢出会话的观察者", log.String("会话ID", sessionId))
			})
		}
		service.WriteCloseMessage(nextSession, nextSession.Mode, code, reason)
		nextSession.Close()
		if nextSession.Observer != nil {
			nextSession.Observer.Clear()
		}
	} else if session.GlobalSessionManager.ClosingByOthers(sessionId) {
		// 会话已被另一次关闭取走，由它写断开状态。例如管理员强制断开时先关闭连接，
		// 终端处理协程随即发现连接断开、以「用户正常退出」再关一次，不能抢先写入而覆盖强制断开的原因
		return
	}

	service.DisDBSess(sessionId, code, reason)

	mutex.Lock()
	defer mutex.Unlock()
	// 会话共享随会话结束；录像排队上传到对象存储（未启用时不做任何事）
	sessionSharing.EndBySession(sessionId)
	go RecordingStorageService.OnSessionClosed(sessionId)
}

func (service sessionService) WriteCloseMessage(sess *session.Session, mode string, code int, reason string) {
	switch mode {
	case nt.Guacd:
		err := guacamole.NewInstruction("error", "", strconv.Itoa(code))
		_ = sess.WriteString(err.String())
		disconnect := guacamole.NewInstruction("disconnect")
		_ = sess.WriteString(disconnect.String())
	case nt.Native, nt.Terminal, nt.DbMode, nt.DbNativeMode:
		msg := `0` + reason
		_ = sess.WriteString(msg)
	}
}

// disDBSessRetries 断开会话时更新数据库的重试间隔：SQLite 并发写失败、数据库短暂不可用时重试，
// 仍失败时记日志，由定时任务把管理器里已不存在的“已连接”会话改为断开（见 MarkOrphanedSessions）
var disDBSessRetries = []time.Duration{100 * time.Millisecond, 300 * time.Millisecond, time.Second}

// DisDBSess 把会话标记为已断开（连接中的直接删除）。原实现忽略错误，更新失败的会话会一直显示在线
func (service sessionService) DisDBSess(sessionId string, code int, reason string) {
	err := service.disDBSess(sessionId, code, reason)
	for i := 0; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) && i < len(disDBSessRetries); i++ {
		time.Sleep(disDBSessRetries[i])
		err = service.disDBSess(sessionId, code, reason)
	}
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		log.Error("更新会话断开状态失败，将由定时任务处理", log.String("会话ID", sessionId), log.NamedError("err", err))
	}
}

func (service sessionService) disDBSess(sessionId string, code int, reason string) error {
	// 会话 ID 来自内部流程（隧道、代理），按 ID 直接处理，不限定组织
	return env.GetDB().Transaction(func(tx *gorm.DB) error {
		c := service.TxContext(orgctx.Background(), tx)
		s, err := repository.SessionRepository.FindById(c, sessionId)
		if err != nil {
			return err
		}

		if s.Status == nt.Disconnected {
			// 已由真正的关闭（或先到的一次关闭）写入，不覆盖它的断开原因
			return nil
		}

		if s.Status == nt.Connecting {
			// 会话还未建立成功，无需保留数据
			if err := repository.SessionRepository.DeleteById(c, sessionId); err != nil {
				return err
			}
			return repository.SessionCommandRepository.DeleteBySessionId(c, sessionId)
		}

		ss := model.Session{}
		ss.ID = sessionId
		ss.Status = nt.Disconnected
		ss.DisconnectedTime = common.NowJsonTime()
		ss.Code = code
		ss.Message = reason
		ss.Password = "-"
		ss.PrivateKey = "-"
		ss.Passphrase = "-"

		// 按读到的状态做条件更新：MySQL 下并发的两次关闭只有先到的一次生效，不会互相覆盖断开原因
		res := tx.WithContext(c).Model(&model.Session{}).Where("id = ? and status = ?", sessionId, s.Status).Updates(&ss)
		if res.Error == nil && res.RowsAffected > 0 && s.Status == nt.Connected {
			s.DisconnectedTime, s.Code, s.Message = ss.DisconnectedTime, code, reason
			repository.AuditOutboxRepository.AddSessionEnd(c, s)
		}
		return res.Error
	})
}

func (service sessionService) FindByIdAndDecrypt(c context.Context, id string) (o model.Session, err error) {
	sess, err := repository.SessionRepository.FindById(c, id)
	if err != nil {
		return o, err
	}
	if err := service.Decrypt(&sess); err != nil {
		return o, err
	}
	return sess, nil
}

func (service sessionService) Decrypt(item *model.Session) error {
	if item.Password != "" && item.Password != "-" {
		decrypted, err := utils.DecryptString(item.Password, config.GlobalCfg.EncryptionPassword)
		if err != nil {
			return err
		}
		item.Password = decrypted
	}
	if item.PrivateKey != "" && item.PrivateKey != "-" {
		decrypted, err := utils.DecryptString(item.PrivateKey, config.GlobalCfg.EncryptionPassword)
		if err != nil {
			return err
		}
		item.PrivateKey = decrypted
	}
	if item.Passphrase != "" && item.Passphrase != "-" {
		decrypted, err := utils.DecryptString(item.Passphrase, config.GlobalCfg.EncryptionPassword)
		if err != nil {
			return err
		}
		item.Passphrase = decrypted
	}
	return nil
}

func (service sessionService) renderBoolToStr(b *bool) string {
	if *(b) == true {
		return "1"
	}
	return "0"
}

// minFreeDisk 录像目录所在磁盘的最低剩余空间。低于它时拒绝建立新会话：
// 录像写不进去的会话没有审计记录，磁盘写满还会让数据库无法写入。
const minFreeDisk = 1 << 30

func CheckRecordingDisk() error {
	usage, err := disk.Usage(config.GlobalCfg.Guacd.Recording)
	if err != nil {
		return nil // 无法获取时不阻止接入
	}
	if usage.Free < minFreeDisk {
		return fmt.Errorf("录像目录所在磁盘剩余空间不足（%d MB），请清理历史录像或扩容后再接入", usage.Free>>20)
	}
	return nil
}

// Create 新建会话。accountId 为资产上的账号，空表示资产的默认账号
func (service sessionService) Create(ctx context.Context, clientIp, assetId, accountId, mode string, user *model.User) (*model.Session, error) {
	if err := CheckRecordingDisk(); err != nil {
		return nil, err
	}
	asset, err := repository.AssetRepository.FindById(ctx, assetId)
	if err != nil {
		return nil, err
	}

	var (
		upload     = "1"
		download   = "1"
		_delete    = "1"
		rename     = "1"
		edit       = "1"
		createDir  = "1"
		fileSystem = "1"
		_copy      = "1"
		paste      = "1"
	)

	login, err := AssetAccountService.Resolve(ctx, &asset, accountId)
	if err != nil {
		return nil, err
	}

	commandFilterId := ""
	if !UserService.CanAccessAllAssets(ctx, user) {
		// 没有「资产接入」权限时必须有资产授权。创建者也不例外：否则只有新建或编辑资产权限的管理员
		// 可以新建资产、绑定任意凭证并接入（原实现只校验普通用户，受角色限制的管理员可接入任意资产）
		candidates, err := AuthorisedService.AuthorisedCandidates(ctx, user.ID, assetId)
		if err != nil {
			return nil, err
		}
		if len(candidates) == 0 {
			return nil, errors.New("您没有权限访问此资产")
		}
		// 授权限定了账号时，只能用其中的登录用户名；按账号选出适用的授权（命令过滤、授权策略随之确定）
		authorised := PickAuthorised(candidates, login.Username)
		if authorised == nil {
			return nil, errors.New("您没有权限使用此账号登录该资产")
		}
		commandFilterId = authorised.CommandFilterId
		strategyId := authorised.StrategyId
		if strategyId != "" {
			strategy, err := repository.StrategyRepository.FindById(ctx, strategyId)
			if err != nil {
				if !errors.Is(gorm.ErrRecordNotFound, err) {
					return nil, err
				}
				// 引用的策略已被删除：按最严格处理，而不是放开全部文件与剪贴板权限
				upload, download, _delete, rename, edit, _copy, paste = "0", "0", "0", "0", "0", "0", "0"
				createDir = "0"
			} else {
				upload = service.renderBoolToStr(strategy.Upload)
				download = service.renderBoolToStr(strategy.Download)
				_delete = service.renderBoolToStr(strategy.Delete)
				rename = service.renderBoolToStr(strategy.Rename)
				edit = service.renderBoolToStr(strategy.Edit)
				createDir = service.renderBoolToStr(strategy.CreateDir)
				_copy = service.renderBoolToStr(strategy.Copy)
				paste = service.renderBoolToStr(strategy.Paste)
			}
		}
	}

	var storageId = ""
	if nt.RDP == asset.Protocol {
		attr, err := repository.AssetRepository.FindAssetAttrMapByAssetId(ctx, assetId)
		if err != nil {
			return nil, err
		}
		if "true" == attr[guacamole.EnableDrive] {
			fileSystem = "1"
			storageId = attr[guacamole.DrivePath]
			if storageId == "" {
				storageId = user.ID
			}
		} else {
			fileSystem = "0"
		}
	}
	if fileSystem != "1" {
		fileSystem = "0"
	}
	if upload != "1" {
		upload = "0"
	}
	if download != "1" {
		download = "0"
	}
	if _delete != "1" {
		_delete = "0"
	}
	if rename != "1" {
		rename = "0"
	}
	if edit != "1" {
		edit = "0"
	}
	if createDir != "1" {
		createDir = "0"
	}
	if _copy != "1" {
		_copy = "0"
	}
	if paste != "1" {
		paste = "0"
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
		ClientIP:        clientIp,
		Mode:            mode,
		FileSystem:      fileSystem,
		Upload:          upload,
		Download:        download,
		Delete:          _delete,
		Rename:          rename,
		Edit:            edit,
		CreateDir:       createDir,
		Copy:            _copy,
		Paste:           paste,
		StorageId:       storageId,
		AccessGatewayId: asset.AccessGatewayId,
		Reviewed:        false,
	}
	// 创建时先记下时间，未连接会话的清理按它判断是否超过 1 小时（连接时会更新为实际连接时间）
	s.ConnectedTime = common.NowJsonTime()
	s.CommandFilterId = commandFilterId
	if commandFilterId != "" && asset.Protocol == nt.SSH {
		// 命令过滤只能在字符终端里执行：绑定了过滤器的 SSH 会话不允许走 guacd 图形模式
		s.Mode = nt.Native
		// 能上传、在线编辑或重命名文件时，可以改 ~/.bashrc、crontab 等间接执行被禁的命令
		s.Upload, s.Edit, s.Rename = "0", "0", "0"
	}
	if nt.Anonymous != user.Type {
		s.Creator = user.ID
	}

	if err := repository.SessionRepository.Create(ctx, s); err != nil {
		return nil, err
	}
	// 最后接入时间在隧道真正建立后写入。创建会话只是一次尝试，失败或中途离开不应看起来像已经接入。
	return s, nil
}

// NoteAssetAccess 记录资产被成功接入。
func (service sessionService) NoteAssetAccess(assetId string) {
	if assetId == "" {
		return
	}
	_ = repository.AssetRepository.UpdateLastAccessTime(orgctx.Background(), assetId, common.NowJsonTime())
}

// FailUnused 连接在登记为在线会话之前失败。
// 仍是 no_connect 的记为已断开并清除凭证；已经写成已连接但没进会话管理器的也断开，避免留下假在线。
// 已在会话管理器中的不处理。
func (service sessionService) FailUnused(sessionId string, code int, reason string) {
	if session.GlobalSessionManager.GetById(sessionId) != nil {
		return
	}
	ok, err := repository.SessionRepository.DisconnectIfUnused(orgctx.Background(), sessionId, code, reason)
	if err != nil || ok {
		return
	}
	s, err := repository.SessionRepository.FindById(orgctx.Background(), sessionId)
	if err != nil || s.Status != nt.Connected {
		return
	}
	service.CloseSessionById(sessionId, code, reason)
}

// DropUnused 删除用户在隧道建立前放弃的会话。已连接、已断开或仍在会话管理器中的不删。
func (service sessionService) DropUnused(sessionId string) (bool, error) {
	if session.GlobalSessionManager.GetById(sessionId) != nil {
		return false, nil
	}
	return repository.SessionRepository.DeleteIfUnused(orgctx.Background(), sessionId)
}

func (service sessionService) FixSshMode() error {
	return repository.SessionRepository.UpdateMode(orgctx.Background())
}

// forcedDisconnect 与 api.ForcedDisconnect 一致（强制断开）
const forcedDisconnect = 802

// liveSessions 连接中、已连接的会话
func (service sessionService) liveSessions() []model.Session {
	sessions, err := repository.SessionRepository.FindByStatusIn(orgctx.Background(), []string{nt.Connecting, nt.Connected})
	if err != nil {
		log.Error("查询在线会话失败", log.NamedError("err", err))
		return nil
	}
	return sessions
}

// CloseSessionsByUser 断开用户的全部在线会话（用户被停用或删除时调用；原实现只注销令牌，已打开的会话继续可用）
func (service sessionService) CloseSessionsByUser(userId, reason string) {
	sessionSharing.KickUser(userId, reason)
	for _, s := range service.liveSessions() {
		if s.Creator == userId {
			service.CloseSessionById(s.ID, forcedDisconnect, reason)
		}
	}
}

// CloseUnauthorisedSessions 资产授权被取消后，断开该资产上已无权访问的在线会话
func (service sessionService) CloseUnauthorisedSessions(assetId string) {
	// 共享会话中已无授权的加入者收回操作权（会话本身可能仍然有效）
	sessionSharing.RecheckControl(assetId)
	for _, s := range service.liveSessions() {
		if s.AssetId != assetId {
			continue
		}
		// 在会话所在组织内重新检查授权
		ctx := orgctx.WithOrg(context.Background(), s.OrgId)
		user, err := repository.UserRepository.FindById(ctx, s.Creator)
		if err == nil && UserService.CanAccessAllAssets(ctx, &user) {
			continue
		}
		if err == nil {
			if authorised, err := AuthorisedService.GetAuthorisedFor(ctx, user.ID, assetId, s.Username); err == nil && authorised != nil && authorised.ID != "" {
				continue
			}
		}
		service.CloseSessionById(s.ID, forcedDisconnect, "资产授权已被取消")
	}
}

// sessionAuthorised 会话创建者当前是否仍有权访问该资产（授权被取消或已过有效期时为 false）
func sessionAuthorised(s *model.Session) bool {
	if s.Creator == "" {
		return true
	}
	// 在会话所在组织内检查；创建者已不是该组织成员（被移出）时视为失效
	ctx := orgctx.WithOrg(context.Background(), s.OrgId)
	if !OrgService.CanActIn(s.OrgId, s.Creator) {
		return false
	}
	user, err := repository.UserRepository.FindById(ctx, s.Creator)
	if err != nil {
		return false
	}
	if UserService.CanAccessAllAssets(ctx, &user) {
		return true
	}
	authorised, err := AuthorisedService.GetAuthorisedFor(ctx, user.ID, s.AssetId, s.Username)
	if err != nil {
		return true // 查询出错时不误断会话，下一轮再检查
	}
	// 授权改为限定其他账号后，用原账号登录的会话同样视为失效
	return authorised != nil && authorised.ID != ""
}

// EnforceSessionPolicies 由定时任务调用：断开授权已失效（取消或过期）、空闲超时、超过最长时长的在线会话。
func (service sessionService) EnforceSessionPolicies() {
	sessionSharing.RecheckControl("")
	idle := time.Duration(PropertyService.Int("session-idle-timeout", 0, 0, 7*24*60)) * time.Minute
	maxDuration := time.Duration(PropertyService.Int("session-max-duration", 0, 0, 30*24*60)) * time.Minute
	now := time.Now()
	for _, s := range service.liveSessions() {
		live := session.GlobalSessionManager.GetById(s.ID)
		if live == nil {
			continue
		}
		switch {
		case !sessionAuthorised(&s):
			service.CloseSessionById(s.ID, forcedDisconnect, "资产授权已失效")
		case idle > 0 && now.Sub(live.LastActive()) >= idle:
			service.CloseSessionById(s.ID, forcedDisconnect, fmt.Sprintf("空闲超过 %d 分钟，会话已断开", int(idle.Minutes())))
		case maxDuration > 0 && now.Sub(live.Started()) >= maxDuration:
			service.CloseSessionById(s.ID, forcedDisconnect, fmt.Sprintf("会话时长超过 %d 分钟，已断开", int(maxDuration.Minutes())))
		}
	}
}

// orphanGrace 标记为已连接、但还没加入会话管理器的短暂间隔；超过该时长仍不在管理器里的会话视为遗留
const orphanGrace = 2 * time.Minute

// orphanSuspects 上一轮清理时不在管理器里的会话；连续两轮都不在才标记，避开正常关闭的短暂间隔。只由定时任务访问
var (
	orphanSuspects   = map[string]bool{}
	orphanSuspectsMu sync.Mutex
)

// MarkOrphanedSessions 由定时任务调用：数据库里“已连接”、但会话管理器里已没有对应连接的会话
// （断开时更新数据库失败、进程内异常退出的连接）改为已断开，避免一直显示在线。返回处理的数量
func (service sessionService) MarkOrphanedSessions() int {
	sessions, err := repository.SessionRepository.FindByStatus(orgctx.Background(), nt.Connected)
	if err != nil {
		log.Error("查询在线会话失败", log.NamedError("err", err))
		return 0
	}
	orphanSuspectsMu.Lock()
	defer orphanSuspectsMu.Unlock()
	suspects := map[string]bool{}
	n := 0
	for _, s := range sessions {
		m := session.GlobalSessionManager
		if m.GetById(s.ID) != nil || m.IsClosing(s.ID) || time.Since(s.ConnectedTime.Time) < orphanGrace {
			continue
		}
		suspects[s.ID] = true
		if !orphanSuspects[s.ID] {
			continue
		}
		if err := service.disDBSess(s.ID, forcedDisconnect, "连接已不存在"); err != nil {
			log.Error("标记遗留会话为已断开失败", log.String("会话ID", s.ID), log.NamedError("err", err))
			continue
		}
		n++
	}
	orphanSuspects = suspects
	if n > 0 {
		log.Warn("已把遗留的在线会话标记为断开", log.Int("数量", n))
	}
	return n
}

// StillAuthorised 会话创建者当前是否仍有权访问该资产（授权取消、过期或改为限定其他账号时为 false）。
// 命令复核通过后、执行之前再确认一次：审批可能持续几分钟，期间授权可能已经失效
func (service sessionService) StillAuthorised(sessionId string) bool {
	s, err := repository.SessionRepository.FindById(orgctx.Background(), sessionId)
	if err != nil {
		return false
	}
	return sessionAuthorised(&s)
}
