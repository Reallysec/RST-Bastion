// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"bufio"
	"context"
	"errors"
	"io"
	"io/ioutil"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"next-terminal/server/common"
	"next-terminal/server/config"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"

	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

var StorageService = new(storageService)

type storageService struct {
}

func (service storageService) InitStorages() error {
	users, err := repository.UserRepository.FindAll(context.TODO())
	if err != nil {
		return err
	}
	for i := range users {
		userId := users[i].ID
		_, err := repository.StorageRepository.FindByOwnerIdAndDefault(context.TODO(), userId, true)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			err = service.CreateStorageByUser(context.TODO(), &users[i])
			if err != nil {
				return err
			}
		}
	}

	drivePath := service.GetBaseDrivePath()
	storages, err := repository.StorageRepository.FindAll(context.TODO())
	if err != nil {
		return err
	}
	for i := 0; i < len(storages); i++ {
		storage := storages[i]
		// 判断是否为遗留的数据：磁盘空间在，但用户已删除
		if storage.IsDefault {
			var userExist = false
			for j := range users {
				if storage.ID == users[j].ID {
					userExist = true
					break
				}
			}

			if !userExist {
				if err := service.DeleteStorageById(context.TODO(), storage.ID, true); err != nil {
					return err
				}
				// 已删除，不要在下面又把目录建回来
				continue
			}
		}

		storageDir := path.Join(drivePath, storage.ID)
		if !utils.FileExists(storageDir) {
			if err := os.MkdirAll(storageDir, os.ModePerm); err != nil {
				return err
			}
		}
	}
	return nil
}

func (service storageService) CreateStorageByUser(c context.Context, user *model.User) error {
	drivePath := service.GetBaseDrivePath()
	var limitSize int64
	property, err := repository.PropertyRepository.FindByName(c, "user-default-storage-size")
	if err != nil {
		return err
	}
	limitSize, err = strconv.ParseInt(property.Value, 10, 64)
	if err != nil {
		return err
	}

	limitSize = limitSize * 1024 * 1024
	if limitSize < 0 {
		limitSize = -1
	}

	storage := model.Storage{
		ID:        user.ID,
		Name:      user.Nickname + "的默认空间",
		IsShare:   false,
		IsDefault: true,
		LimitSize: limitSize,
		Owner:     user.ID,
		Created:   common.NowJsonTime(),
	}
	storageDir := path.Join(drivePath, storage.ID)
	if err := os.MkdirAll(storageDir, os.ModePerm); err != nil {
		return err
	}
	err = repository.StorageRepository.Create(c, &storage)
	if err != nil {
		_ = os.RemoveAll(storageDir)
		return err
	}
	return nil
}

type File struct {
	Name    string          `json:"name"`
	Path    string          `json:"path"`
	IsDir   bool            `json:"isDir"`
	Mode    string          `json:"mode"`
	IsLink  bool            `json:"isLink"`
	ModTime common.JsonTime `json:"modTime"`
	Size    int64           `json:"size"`
}

func (service storageService) Ls(drivePath, remoteDir string) ([]File, error) {
	remoteDir = path.Clean("/" + filepath.ToSlash(remoteDir))
	fileInfos, err := ioutil.ReadDir(filepath.Join(drivePath, filepath.FromSlash(remoteDir)))
	if err != nil {
		return nil, err
	}

	var files = make([]File, 0)
	for i := range fileInfos {
		file := File{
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
	return files, nil
}

func (service storageService) GetBaseDrivePath() string {
	return config.GlobalCfg.Guacd.Drive
}

var errIllegalPath = errors.New("非法请求 :(")

// storageRoot 返回存储空间根目录，storageId 必须是单级目录名。
func (service storageService) storageRoot(storageId string) (string, error) {
	if storageId == "" || storageId == "." || storageId == ".." || strings.ContainsAny(storageId, `/\`) {
		return "", errIllegalPath
	}
	base, err := filepath.Abs(service.GetBaseDrivePath())
	if err != nil {
		return "", err
	}
	return filepath.Join(base, storageId), nil
}

// resolvePath 把用户传入的相对路径限制在存储空间根目录之内，防止路径穿越。
// allowRoot 为 false 时拒绝解析到根目录本身（用于删除、重命名、写文件）。
func (service storageService) resolvePath(storageId, rel string, allowRoot bool) (string, error) {
	root, err := service.storageRoot(storageId)
	if err != nil {
		return "", err
	}
	if strings.ContainsRune(rel, 0) {
		return "", errIllegalPath
	}
	p := filepath.Join(root, filepath.Clean(string(filepath.Separator)+filepath.FromSlash(rel)))
	if p == root {
		if !allowRoot {
			return "", errIllegalPath
		}
		return p, nil
	}
	if !strings.HasPrefix(p, root+string(filepath.Separator)) {
		return "", errIllegalPath
	}
	return p, nil
}

func (service storageService) DeleteStorageById(c context.Context, id string, force bool) error {
	root, err := service.storageRoot(id)
	if err != nil {
		return err
	}
	storage, err := repository.StorageRepository.FindById(c, id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	}
	if !force && storage.IsDefault {
		return errors.New("默认空间不能删除")
	}

	// 删除对应的本地目录
	if err := os.RemoveAll(root); err != nil {
		return err
	}
	if err := repository.StorageRepository.DeleteById(c, id); err != nil {
		return err
	}
	return nil
}

func (service storageService) StorageUpload(c echo.Context, file *multipart.FileHeader, storageId string) error {
	root, err := service.storageRoot(storageId)
	if err != nil {
		return err
	}
	storage, err := repository.StorageRepository.FindById(context.TODO(), storageId)
	if err != nil {
		return err
	}
	if err := checkStorageQuota(storage, root, file.Size); err != nil {
		return err
	}

	remoteDir := c.QueryParam("dir")
	dir, err := service.resolvePath(storageId, remoteDir, true)
	if err != nil {
		return err
	}
	// 只取文件名部分，忽略客户端携带的目录
	filename := path.Base(strings.ReplaceAll(file.Filename, `\`, "/"))
	dstPath, err := service.resolvePath(storageId, path.Join(remoteDir, filename), false)
	if err != nil {
		return err
	}

	src, err := file.Open()
	if err != nil {
		return err
	}
	defer src.Close()

	// 判断文件夹不存在时自动创建
	if !utils.FileExists(dir) {
		if err := os.MkdirAll(dir, os.ModePerm); err != nil {
			return err
		}
	}
	dst, err := os.Create(dstPath)
	if err != nil {
		return err
	}
	defer dst.Close()

	if _, err = io.Copy(dst, src); err != nil {
		return err
	}
	return nil
}

// DirExists 判断空间内的文件夹是否存在（路径钳制在空间根目录内）
func (service storageService) DirExists(storageId, dir string) bool {
	p, err := service.resolvePath(storageId, dir, true)
	if err != nil {
		return false
	}
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func (service storageService) StorageEdit(file string, fileContent string, storageId string) error {
	realFilePath, err := service.resolvePath(storageId, file, false)
	if err != nil {
		return err
	}
	// 编辑同样受空间配额限制（原实现不检查，可经由编辑接口写入任意大小的内容）
	storage, err := repository.StorageRepository.FindById(context.TODO(), storageId)
	if err != nil {
		return err
	}
	root, err := service.storageRoot(storageId)
	if err != nil {
		return err
	}
	var oldSize int64
	if fi, err := os.Stat(realFilePath); err == nil {
		oldSize = fi.Size()
	}
	if err := checkStorageQuota(storage, root, int64(len(fileContent))-oldSize); err != nil {
		return err
	}
	dstFile, err := os.OpenFile(realFilePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0666)
	if err != nil {
		return err
	}
	defer dstFile.Close()
	write := bufio.NewWriter(dstFile)
	if _, err := write.WriteString(fileContent); err != nil {
		return err
	}
	if err := write.Flush(); err != nil {
		return err
	}
	return nil
}

func (service storageService) StorageDownload(c echo.Context, file, storageId string) error {
	p, err := service.resolvePath(storageId, file, false)
	if err != nil {
		return err
	}
	c.Response().Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filepath.Base(p)}))
	c.Response().Header().Set("Content-Type", "application/octet-stream")

	http.ServeFile(c.Response(), c.Request(), p)
	return nil
}

func (service storageService) StorageLs(remoteDir, storageId string) (error, []File) {
	root, err := service.storageRoot(storageId)
	if err != nil {
		return err, nil
	}
	if _, err := service.resolvePath(storageId, remoteDir, true); err != nil {
		return err, nil
	}
	files, err := service.Ls(root, remoteDir)
	if err != nil {
		return err, nil
	}
	return nil, files
}

func (service storageService) StorageMkDir(remoteDir, storageId string) error {
	p, err := service.resolvePath(storageId, remoteDir, false)
	if err != nil {
		return err
	}
	return os.MkdirAll(p, os.ModePerm)
}

func (service storageService) StorageRm(file, storageId string) error {
	p, err := service.resolvePath(storageId, file, false)
	if err != nil {
		return err
	}
	return os.RemoveAll(p)
}

func (service storageService) StorageRename(oldName, newName, storageId string) error {
	oldPath, err := service.resolvePath(storageId, oldName, false)
	if err != nil {
		return err
	}
	newPath, err := service.resolvePath(storageId, newName, false)
	if err != nil {
		return err
	}
	return os.Rename(oldPath, newPath)
}

// checkStorageQuota 写入 adding 字节前检查空间配额。LimitSize 为 0 或负数表示不限制
// （接口建空间时不传 limitSize 即为 0，旧数据里也有 0，不能当作“不允许写入”）。
func checkStorageQuota(storage model.Storage, root string, adding int64) error {
	if storage.LimitSize <= 0 || adding <= 0 {
		return nil
	}
	dirSize, err := utils.DirSize(root)
	if err != nil {
		return err
	}
	if dirSize+adding > storage.LimitSize {
		return errors.New("可用空间不足")
	}
	return nil
}

// ValidDriveId 检查 RDP 映射空间 ID：必须是单级目录名且对应一个存在的存储空间，
// 否则资产属性里的 ".." 之类会把整个数据目录映射给 guacd。
func (service storageService) ValidDriveId(c context.Context, storageId string) bool {
	if _, err := service.storageRoot(storageId); err != nil {
		return false
	}
	_, err := repository.StorageRepository.FindById(c, storageId)
	return err == nil
}
