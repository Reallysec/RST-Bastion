// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"bufio"
	"errors"
	"io"
	"mime"
	"net/http"
	"next-terminal/server/common"
	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"next-terminal/server/global/session"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/labstack/echo/v4"
)

// auditLockedMessage 打开「禁止手动删除审计记录」后，删除和清空接口的提示
const auditLockedMessage = "已禁止手动删除审计记录，可在系统设置的「日志」中关闭"

type SessionApi struct{}

func (api SessionApi) SessionPagingEndpoint(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	status := c.QueryParam("status")
	userId := c.QueryParam("userId")
	clientIp := c.QueryParam("clientIp")
	assetId := c.QueryParam("assetId")
	protocol := c.QueryParam("protocol")
	reviewed := c.QueryParam("reviewed")

	items, total, err := repository.SessionRepository.Find(Ctx(c), pageIndex, pageSize, status, userId, clientIp, assetId, protocol, reviewed)

	if err != nil {
		return err
	}

	// 已上传到对象存储（本地副本可能已删除）的录像同样可以回放
	var uploaded map[string]bool
	if status == nt.Disconnected {
		ids := make([]string, 0, len(items))
		for i := range items {
			ids = append(ids, items[i].ID)
		}
		uploaded = service.RecordingStorageService.Uploaded(ids)
	}
	for i := 0; i < len(items); i++ {
		if status == nt.Disconnected && len(items[i].Recording) > 0 {

			var recording string
			if items[i].Mode == nt.Native || items[i].Mode == nt.Terminal {
				recording = items[i].Recording
			} else {
				recording = items[i].Recording + "/recording"
			}

			if utils.FileExists(recording) || uploaded[items[i].ID] {
				items[i].Recording = "1"
			} else {
				items[i].Recording = "0"
			}
		} else {
			items[i].Recording = "0"
		}
	}

	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}

func (api SessionApi) SessionDeleteEndpoint(c echo.Context) error {
	sessionIds := strings.Split(c.Param("id"), ",")
	if service.AuditDeleteLocked() {
		return Fail(c, -1, auditLockedMessage)
	}
	err := service.SessionService.DeleteByIds(Ctx(c), sessionIds)
	if err != nil {
		return err
	}

	return Success(c, nil)
}

func (api SessionApi) SessionClearEndpoint(c echo.Context) error {
	if service.AuditDeleteLocked() {
		return Fail(c, -1, auditLockedMessage)
	}
	err := service.SessionService.ClearOfflineSession(Ctx(c))
	if err != nil {
		return err
	}
	return Success(c, nil)
}

func (api SessionApi) SessionReviewedEndpoint(c echo.Context) error {
	sessionIds := strings.Split(c.Param("id"), ",")
	if err := repository.SessionRepository.UpdateReadByIds(Ctx(c), true, sessionIds); err != nil {
		return err
	}
	return Success(c, nil)
}

func (api SessionApi) SessionUnViewedEndpoint(c echo.Context) error {
	sessionIds := strings.Split(c.Param("id"), ",")
	if err := repository.SessionRepository.UpdateReadByIds(Ctx(c), false, sessionIds); err != nil {
		return err
	}
	return Success(c, nil)
}

func (api SessionApi) SessionReviewedAllEndpoint(c echo.Context) error {
	if err := service.SessionService.ReviewedAll(Ctx(c)); err != nil {
		return err
	}
	return Success(c, nil)
}

func (api SessionApi) SessionConnectEndpoint(c echo.Context) error {
	sessionId := c.Param("id")
	if _, err := findOwnSession(c, sessionId); err != nil {
		return err
	}

	// 会话状态由服务端在隧道建立时写入；这里只更新资产在线状态。
	// 原实现在这里改为已连接，对已断开的会话调用也会把它改回已连接
	o, err := repository.SessionRepository.FindById(Ctx(c), sessionId)
	if err != nil {
		return err
	}
	asset, err := repository.AssetRepository.FindById(Ctx(c), o.AssetId)
	if err != nil {
		return err
	}
	if !asset.Active {
		asset.Active = true
		_ = repository.AssetRepository.UpdateById(Ctx(c), &asset, asset.ID)
	}

	return Success(c, nil)
}

// SessionCancelEndpoint 会话创建者在隧道建立前离开页面时调用，删除仍未连接的会话。
// 已开始建立隧道或已经连上的会话不会被删除，避免和正在进行的连接互相覆盖。
func (api SessionApi) SessionCancelEndpoint(c echo.Context) error {
	id := c.Param("id")
	s, err := repository.SessionRepository.FindById(Ctx(c), id)
	if err != nil {
		return Success(c, maps.Map{"deleted": false})
	}
	if err := checkSessionOwner(c, &s); err != nil {
		return err
	}
	// 与建隧道共用认领。只先查 map 再删除仍会在两次操作之间被隧道抢走。
	release, ok := reserveTunnel(id)
	if !ok {
		return Success(c, maps.Map{"deleted": false})
	}
	defer release()
	deleted, err := service.SessionService.DropUnused(id)
	if err != nil {
		return err
	}
	return Success(c, maps.Map{"deleted": deleted})
}

func (api SessionApi) SessionDisconnectEndpoint(c echo.Context) error {
	sessionIds := c.Param("id")

	split := strings.Split(sessionIds, ",")
	// 先确认全部会话都在当前组织内：会话管理器是全局的，按 ID 断开不能越过组织
	for i := range split {
		if !sessionInOrg(c, split[i]) {
			return Fail(c, 404, "会话不存在")
		}
	}
	for i := range split {
		service.SessionService.CloseSessionById(split[i], ForcedDisconnect, "管理员强制关闭了此会话")
	}
	return Success(c, nil)
}

// sessionInOrg 会话属于当前组织（全部组织视图下为任一组织）。管理在线会话（断开、加入者、协作记录）前检查
func sessionInOrg(c echo.Context, sessionId string) bool {
	_, err := repository.SessionRepository.FindById(Ctx(c), sessionId)
	return err == nil
}

func (api SessionApi) SessionResizeEndpoint(c echo.Context) error {
	width := c.QueryParam("width")
	height := c.QueryParam("height")
	sessionId := c.Param("id")

	if len(width) == 0 || len(height) == 0 {
		return errors.New("参数异常")
	}
	if _, err := findOwnSession(c, sessionId); err != nil {
		return err
	}

	intWidth, _ := strconv.Atoi(width)
	intHeight, _ := strconv.Atoi(height)

	if err := repository.SessionRepository.UpdateWindowSizeById(Ctx(c), intWidth, intHeight, sessionId); err != nil {
		return err
	}
	return Success(c, "")
}

func (api SessionApi) SessionCreateEndpoint(c echo.Context) error {
	assetId := c.QueryParam("assetId")
	mode := c.QueryParam("mode")

	if mode == nt.Native {
		mode = nt.Native
	} else {
		mode = nt.Guacd
	}

	user, _ := GetCurrentAccount(c)

	s, err := service.SessionService.Create(Ctx(c), c.RealIP(), assetId, c.QueryParam("accountId"), mode, user)
	if err != nil {
		return err
	}

	return Success(c, echo.Map{
		"id":         s.ID,
		"upload":     s.Upload,
		"download":   s.Download,
		"delete":     s.Delete,
		"rename":     s.Rename,
		"edit":       s.Edit,
		"createDir":  s.CreateDir,
		"storageId":  s.StorageId,
		"fileSystem": s.FileSystem,
		"copy":       s.Copy,
		"paste":      s.Paste,
	})
}

func (api SessionApi) SessionUploadEndpoint(c echo.Context) error {
	sessionId := c.Param("id")
	s, err := findOwnSession(c, sessionId)
	if err != nil {
		return err
	}
	if s.Upload != "1" {
		return errors.New("禁止操作")
	}

	file, err := c.FormFile("file")
	if err != nil {
		return err
	}

	filename := file.Filename
	src, err := file.Open()
	if err != nil {
		return err
	}

	remoteDir := c.QueryParam("dir")
	remoteFile := path.Join(remoteDir, filename)

	// 记录日志
	account, _ := GetCurrentAccount(c)
	_ = service.StorageLogService.Save(Ctx(c), s.AssetId, sessionId, account.ID, nt.StorageLogActionUpload, remoteFile)

	if "ssh" == s.Protocol {
		sftpClient, err := sessionSftp(sessionId)
		if err != nil {
			return err
		}
		// 文件夹不存在时自动创建文件夹（需要「创建文件夹」权限）
		if _, err := sftpClient.Stat(remoteDir); os.IsNotExist(err) {
			if s.CreateDir != "1" {
				return errors.New("禁止操作")
			}
			if err := sftpClient.MkdirAll(remoteDir); err != nil {
				return err
			}
		}

		dstFile, err := sftpClient.Create(remoteFile)
		if err != nil {
			return err
		}
		defer dstFile.Close()

		counter := &WriteCounter{Resp: c.Response()}

		c.Response().Header().Set(echo.HeaderContentType, `text/event-stream`)
		c.Response().WriteHeader(http.StatusOK)

		srcReader := io.TeeReader(src, counter)
		if _, err = io.Copy(dstFile, srcReader); err != nil {
			return err
		}
		return Success(c, nil)
	} else if "rdp" == s.Protocol {
		if s.CreateDir != "1" && !service.StorageService.DirExists(s.StorageId, remoteDir) {
			return errors.New("禁止操作")
		}
		if err := service.StorageService.StorageUpload(c, file, s.StorageId); err != nil {
			return err
		}
		return Success(c, nil)
	}

	return err
}

func (api SessionApi) SessionEditEndpoint(c echo.Context) error {
	sessionId := c.Param("id")
	s, err := findOwnSession(c, sessionId)
	if err != nil {
		return err
	}
	if s.Edit != "1" {
		return errors.New("禁止操作")
	}
	file := c.FormValue("file")
	fileContent := c.FormValue("fileContent")

	// 记录日志（原实现在线编辑不记录文件日志）
	account, _ := GetCurrentAccount(c)
	_ = service.StorageLogService.Save(Ctx(c), s.AssetId, sessionId, account.ID, nt.StorageLogActionEdit, file)

	if "ssh" == s.Protocol {
		sftpClient, err := sessionSftp(sessionId)
		if err != nil {
			return err
		}
		dstFile, err := sftpClient.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
		if err != nil {
			return err
		}
		defer dstFile.Close()
		write := bufio.NewWriter(dstFile)
		if _, err := write.WriteString(unixText(fileContent)); err != nil {
			return err
		}
		if err := write.Flush(); err != nil {
			return err
		}
		return Success(c, nil)
	} else if "rdp" == s.Protocol {
		if err := service.StorageService.StorageEdit(file, fileContent, s.StorageId); err != nil {
			return err
		}
		return Success(c, nil)
	}
	return err
}

func (api SessionApi) SessionDownloadEndpoint(c echo.Context) error {
	sessionId := c.Param("id")
	s, err := findOwnSession(c, sessionId)
	if err != nil {
		return err
	}
	if s.Download != "1" {
		return errors.New("禁止操作")
	}
	file := c.QueryParam("file")

	// 记录日志
	account, _ := GetCurrentAccount(c)
	_ = service.StorageLogService.Save(Ctx(c), s.AssetId, sessionId, account.ID, nt.StorageLogActionDownload, file)

	// 获取带后缀的文件名称
	filenameWithSuffix := path.Base(file)
	if "ssh" == s.Protocol {
		sftpClient, err := sessionSftp(sessionId)
		if err != nil {
			return err
		}

		dstFile, err := sftpClient.Open(file)
		if err != nil {
			return err
		}

		defer dstFile.Close()
		c.Response().Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filenameWithSuffix}))
		// 直接流式传输，避免大文件整体读入内存
		return c.Stream(http.StatusOK, echo.MIMEOctetStream, dstFile)
	} else if "rdp" == s.Protocol {
		storageId := s.StorageId
		return service.StorageService.StorageDownload(c, file, storageId)
	}

	return err
}

func (api SessionApi) SessionLsEndpoint(c echo.Context) error {
	sessionId := c.Param("id")
	s, err := findOwnSession(c, sessionId)
	if err != nil {
		return err
	}

	remoteDir := c.FormValue("dir")
	if "ssh" == s.Protocol {
		sftpClient, err := sessionSftp(sessionId)
		if err != nil {
			return err
		}

		fileInfos, err := sftpClient.ReadDir(remoteDir)
		if err != nil {
			return err
		}

		var files = make([]service.File, 0)
		for i := range fileInfos {

			file := service.File{
				Name:    fileInfos[i].Name(),
				Path:    path.Join(remoteDir, fileInfos[i].Name()),
				IsDir:   fileInfos[i].IsDir(),
				Mode:    fileInfos[i].Mode().String(),
				IsLink:  fileInfos[i].Mode()&os.ModeSymlink == os.ModeSymlink,
				ModTime: common.NewJsonTime(fileInfos[i].ModTime()),
				Size:    fileInfos[i].Size(),
			}

			files = append(files, file)
		}

		return Success(c, files)
	} else if "rdp" == s.Protocol {
		storageId := s.StorageId
		err, files := service.StorageService.StorageLs(remoteDir, storageId)
		if err != nil {
			return err
		}
		return Success(c, files)
	}

	return errors.New("当前协议不支持此操作")
}

func (api SessionApi) SessionMkDirEndpoint(c echo.Context) error {
	sessionId := c.Param("id")
	s, err := findOwnSession(c, sessionId)
	if err != nil {
		return err
	}
	// 授权策略的「创建文件夹」开关（原实现沿用上传权限，开关不生效）
	if s.CreateDir != "1" {
		return errors.New("禁止操作")
	}
	remoteDir := c.QueryParam("dir")

	// 记录日志
	account, _ := GetCurrentAccount(c)
	_ = service.StorageLogService.Save(Ctx(c), s.AssetId, sessionId, account.ID, nt.StorageLogActionMkdir, remoteDir)

	if "ssh" == s.Protocol {
		sftpClient, err := sessionSftp(sessionId)
		if err != nil {
			return err
		}
		if err := sftpClient.Mkdir(remoteDir); err != nil {
			return err
		}
		return Success(c, nil)
	} else if "rdp" == s.Protocol {
		storageId := s.StorageId
		if err := service.StorageService.StorageMkDir(remoteDir, storageId); err != nil {
			return err
		}
		return Success(c, nil)
	}
	return errors.New("当前协议不支持此操作")
}

func (api SessionApi) SessionRmEndpoint(c echo.Context) error {
	sessionId := c.Param("id")
	s, err := findOwnSession(c, sessionId)
	if err != nil {
		return err
	}
	if s.Delete != "1" {
		return errors.New("禁止操作")
	}
	// 文件夹或者文件
	file := c.FormValue("file")

	// 记录日志
	account, _ := GetCurrentAccount(c)
	_ = service.StorageLogService.Save(Ctx(c), s.AssetId, sessionId, account.ID, nt.StorageLogActionRm, file)

	if "ssh" == s.Protocol {
		sftpClient, err := sessionSftp(sessionId)
		if err != nil {
			return err
		}

		stat, err := sftpClient.Stat(file)
		if err != nil {
			return err
		}

		if stat.IsDir() {
			// 原实现只删除一层子项，非空子目录会导致删除失败
			if err := sftpClient.RemoveAll(file); err != nil {
				return err
			}
		} else if err := sftpClient.Remove(file); err != nil {
			return err
		}

		return Success(c, nil)
	} else if "rdp" == s.Protocol {
		storageId := s.StorageId
		if err := service.StorageService.StorageRm(file, storageId); err != nil {
			return err
		}
		return Success(c, nil)
	}

	return errors.New("当前协议不支持此操作")
}

func (api SessionApi) SessionRenameEndpoint(c echo.Context) error {
	sessionId := c.Param("id")
	s, err := findOwnSession(c, sessionId)
	if err != nil {
		return err
	}
	if s.Rename != "1" {
		return errors.New("禁止操作")
	}
	oldName := c.QueryParam("oldName")
	newName := c.QueryParam("newName")

	// 记录日志
	account, _ := GetCurrentAccount(c)
	_ = service.StorageLogService.Save(Ctx(c), s.AssetId, sessionId, account.ID, nt.StorageLogActionRename, oldName)

	if "ssh" == s.Protocol {
		sftpClient, err := sessionSftp(sessionId)
		if err != nil {
			return err
		}

		if err := sftpClient.Rename(oldName, newName); err != nil {
			return err
		}

		return Success(c, nil)
	} else if "rdp" == s.Protocol {
		storageId := s.StorageId
		if err := service.StorageService.StorageRename(oldName, newName, storageId); err != nil {
			return err
		}
		return Success(c, nil)
	}
	return errors.New("当前协议不支持此操作")
}

func (api SessionApi) SessionRecordingEndpoint(c echo.Context) error {
	sessionId := c.Param("id")
	s, err := repository.SessionRepository.FindById(Ctx(c), sessionId)
	if err != nil {
		return err
	}
	// 没有录像时 ServeFile("") 会列出服务进程的工作目录
	if s.Recording == "" || s.Recording == "-" {
		return Fail(c, -1, noRecordingMessage(s))
	}

	_ = repository.SessionRepository.UpdateReadByIds(Ctx(c), true, []string{sessionId})
	return serveRecording(c, s, false)
}

// SessionRecordingDownloadEndpoint 下载录像文件（浏览器原生下载，令牌取自 HttpOnly Cookie）
func (api SessionApi) SessionRecordingDownloadEndpoint(c echo.Context) error {
	s, err := repository.SessionRepository.FindById(Ctx(c), c.Param("id"))
	if err != nil {
		return err
	}
	if s.Recording == "" || s.Recording == "-" {
		return Fail(c, -1, noRecordingMessage(s))
	}
	return serveRecording(c, s, true)
}

func noRecordingMessage(s model.Session) string {
	if s.RecordingExpired {
		return "录像已超过保留时长，已自动删除"
	}
	return "该会话没有录像"
}

// serveRecording 本地录像存在时直接返回；否则从对象存储读取并由服务端转发（支持 Range），
// 浏览器拿不到存储凭证或对象地址
func serveRecording(c echo.Context, s model.Session, attachment bool) error {
	var recording, name string
	if s.Mode == nt.Native || s.Mode == nt.Terminal {
		recording, name = s.Recording, "recording.cast"
	} else {
		recording, name = s.Recording+"/recording", "recording.guac"
	}
	if attachment {
		c.Response().Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": s.ID + "-" + name}))
	}
	if utils.FileExists(recording) {
		http.ServeFile(c.Response(), c.Request(), recording)
		return nil
	}
	remote, err := service.RecordingStorageService.OpenRemote(c.Request().Context(), s.ID)
	if errors.Is(err, os.ErrNotExist) {
		c.Response().Header().Del("Content-Disposition")
		return Fail(c, -1, "录像文件不存在")
	}
	if err != nil {
		c.Response().Header().Del("Content-Disposition")
		return Fail(c, -1, err.Error())
	}
	defer remote.Close()
	c.Response().Header().Set(echo.HeaderContentType, echo.MIMEOctetStream)
	http.ServeContent(c.Response(), c.Request(), name, remote.ModTime, remote)
	return nil
}

func (api SessionApi) SessionGetEndpoint(c echo.Context) error {
	sessionId := c.Param("id")
	s, err := repository.SessionRepository.FindById(Ctx(c), sessionId)
	if err != nil {
		return err
	}
	// 不返回（加密的）资产凭证
	s.Password, s.PrivateKey, s.Passphrase = "", "", ""
	return Success(c, s)
}

func (api SessionApi) SessionStatsEndpoint(c echo.Context) error {
	sessionId := c.Param("id")
	s, err := findOwnSession(c, sessionId)
	if err != nil {
		return err
	}

	if "ssh" != s.Protocol {
		return Fail(c, -1, "不支持当前协议")
	}

	nextSession := session.GlobalSessionManager.GetById(sessionId)
	if nextSession == nil {
		return errors.New("获取会话失败")
	}

	stats, err := GetAllStats(nextSession)
	if err != nil {
		return err
	}
	return Success(c, stats)
}
