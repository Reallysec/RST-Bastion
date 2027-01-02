// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/config"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"

	"github.com/google/uuid"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"gorm.io/gorm"
)

// RecordingStorageService 会话录像保存到 S3 兼容的对象存储。
//
// 流程：会话结束后登记一条待上传记录（recording_objects），后台协程按顺序上传；
// 上传后读回对象的大小与 SHA-256 元数据校验，校验通过才删除本地录像（「保留本地副本」时不删）。
// 失败按指数退避重试，次数用尽后标记为失败，可在设置页手动重试。
// 回放、下载时本地录像不存在则由服务端从对象存储读取并转发（支持 Range），浏览器拿不到存储凭证或对象地址。
// 会话被删除（手动或按保留天数）时，远端对象一并删除；删除失败同样退避重试。
//
// 选用 minio-go：单一模块、依赖少；同时支持路径风格与虚拟主机风格，兼容 AWS S3、MinIO 和 OSS/COS 的 S3 接口；
// GetObject 返回的对象实现了 io.ReadSeeker，可以直接交给 http.ServeContent 处理 Range 请求。
var RecordingStorageService = &recordingStorageService{wake: make(chan struct{}, 1)}

type recordingStorageService struct {
	baseService
	wake      chan struct{}
	startOnce sync.Once
	// runMu 同一时间只有一轮处理（定时器与手动触发不会并发上传同一个会话）
	runMu sync.Mutex
}

const (
	recordingMaxAttempts = 10
	recordingBaseBackoff = 30 * time.Second
	recordingMaxBackoff  = 6 * time.Hour
	// guacd 在连接断开后才把录像写完，结束后等一会儿再上传；文件仍在变化时继续等
	recordingSettle = 15 * time.Second
	recordingBatch  = 20
)

// ObjectStorageView 返回给浏览器的配置（不含密钥）
type ObjectStorageView struct {
	Enabled      bool            `json:"enabled"`
	Endpoint     string          `json:"endpoint"`
	Region       string          `json:"region"`
	Bucket       string          `json:"bucket"`
	Prefix       string          `json:"prefix"`
	AccessKey    string          `json:"accessKey"` // 掩码，如 AKIA****WXYZ
	AccessKeySet bool            `json:"accessKeySet"`
	SecretKeySet bool            `json:"secretKeySet"`
	PathStyle    bool            `json:"pathStyle"`
	SkipVerify   bool            `json:"skipVerify"`
	KeepLocal    bool            `json:"keepLocal"`
	Updated      common.JsonTime `json:"updated"`
}

// ObjectStorageInput 保存或测试的参数；AccessKey、SecretKey 留空表示沿用已保存的值
type ObjectStorageInput struct {
	Enabled    bool   `json:"enabled"`
	Endpoint   string `json:"endpoint"`
	Region     string `json:"region"`
	Bucket     string `json:"bucket"`
	Prefix     string `json:"prefix"`
	AccessKey  string `json:"accessKey"`
	SecretKey  string `json:"secretKey"`
	PathStyle  bool   `json:"pathStyle"`
	SkipVerify bool   `json:"skipVerify"`
	KeepLocal  bool   `json:"keepLocal"`
}

// ObjectStorageStatus 上传状态汇总
type ObjectStorageStatus struct {
	Pending  int64                   `json:"pending"`
	Uploaded int64                   `json:"uploaded"`
	Failed   int64                   `json:"failed"`
	Deleting int64                   `json:"deleting"`
	Failures []model.RecordingObject `json:"failures"`
}

func maskKey(k string) string {
	if k == "" {
		return ""
	}
	if len(k) <= 8 {
		return strings.Repeat("*", len(k))
	}
	return k[:4] + "****" + k[len(k)-4:]
}

// parseEndpoint 校验地址：http(s)://host[:port]，不带协议时按 https；不允许路径、查询与账号信息
func parseEndpoint(raw string) (host string, secure bool, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false, errors.New("请填写对象存储地址")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", false, errors.New("对象存储地址格式不正确，应为 https://host[:port]")
	}
	return u.Host, u.Scheme == "https", nil
}

// cleanPrefix 对象键前缀：去掉首尾的 /，不允许 . 与 .. 路径段
func cleanPrefix(p string) (string, error) {
	p = strings.Trim(strings.TrimSpace(p), "/")
	if p == "" {
		return "", nil
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", errors.New("对象键前缀不正确")
		}
	}
	return p, nil
}

// loadConfig 读取并解密配置；未配置时返回零值与 false
func (s *recordingStorageService) loadConfig() (model.ObjectStorageConfig, bool, error) {
	cfg, err := repository.ObjectStorageRepository.FindConfig(orgctx.Background())
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return cfg, false, nil
	}
	if err != nil {
		return cfg, false, err
	}
	if err := s.decrypt(&cfg, config.GlobalCfg.EncryptionPassword); err != nil {
		return cfg, false, err
	}
	return cfg, true, nil
}

func (s *recordingStorageService) decrypt(cfg *model.ObjectStorageConfig, key []byte) error {
	for _, f := range []*string{&cfg.AccessKey, &cfg.SecretKey} {
		if *f == "" {
			continue
		}
		v, err := utils.DecryptString(*f, key)
		if err != nil {
			return errors.New("对象存储密钥解密失败：" + err.Error())
		}
		*f = v
	}
	return nil
}

func (s *recordingStorageService) encrypt(cfg *model.ObjectStorageConfig, key []byte) error {
	for _, f := range []*string{&cfg.AccessKey, &cfg.SecretKey} {
		if *f == "" {
			continue
		}
		v, err := utils.EncryptString(*f, key)
		if err != nil {
			return err
		}
		*f = v
	}
	return nil
}

// ChangeKey 更换加密密钥时重新加密对象存储的访问密钥
func (s *recordingStorageService) ChangeKey(c context.Context, oldKey, newKey []byte) error {
	cfg, err := repository.ObjectStorageRepository.FindConfig(c)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := s.decrypt(&cfg, oldKey); err != nil {
		return err
	}
	if err := s.encrypt(&cfg, newKey); err != nil {
		return err
	}
	return repository.ObjectStorageRepository.SaveConfig(c, &cfg)
}

// View 当前配置（不含密钥）
func (s *recordingStorageService) View() (ObjectStorageView, error) {
	cfg, ok, err := s.loadConfig()
	if err != nil || !ok {
		return ObjectStorageView{}, err
	}
	return ObjectStorageView{
		Enabled: cfg.Enabled, Endpoint: cfg.Endpoint, Region: cfg.Region, Bucket: cfg.Bucket, Prefix: cfg.Prefix,
		AccessKey: maskKey(cfg.AccessKey), AccessKeySet: cfg.AccessKey != "", SecretKeySet: cfg.SecretKey != "",
		PathStyle: cfg.PathStyle, SkipVerify: cfg.SkipVerify, KeepLocal: cfg.KeepLocal, Updated: cfg.Updated,
	}, nil
}

// merge 把提交的参数与已保存的配置合并：密钥留空时沿用旧值。
// 地址变了（或改为跳过证书校验）而密钥留空时，旧密钥会发往新的服务器，必须重新填写
func (s *recordingStorageService) merge(in ObjectStorageInput) (model.ObjectStorageConfig, model.ObjectStorageConfig, error) {
	current, _, err := s.loadConfig()
	if err != nil {
		return model.ObjectStorageConfig{}, current, err
	}
	host, secure, err := parseEndpoint(in.Endpoint)
	if err != nil {
		return model.ObjectStorageConfig{}, current, err
	}
	prefix, err := cleanPrefix(in.Prefix)
	if err != nil {
		return model.ObjectStorageConfig{}, current, err
	}
	bucket := strings.TrimSpace(in.Bucket)
	if bucket == "" {
		return model.ObjectStorageConfig{}, current, errors.New("请填写存储桶")
	}
	scheme := "http://"
	if secure {
		scheme = "https://"
	}
	cfg := model.ObjectStorageConfig{
		ID: model.ObjectStorageID, Enabled: in.Enabled, Endpoint: scheme + host, Region: strings.TrimSpace(in.Region),
		Bucket: bucket, Prefix: prefix, AccessKey: strings.TrimSpace(in.AccessKey), SecretKey: in.SecretKey,
		PathStyle: in.PathStyle, SkipVerify: in.SkipVerify, KeepLocal: in.KeepLocal,
	}
	if cfg.SecretKey == "" && current.SecretKey != "" {
		if cfg.Endpoint != current.Endpoint || (cfg.SkipVerify && !current.SkipVerify) {
			return cfg, current, errors.New("对象存储地址或证书校验已变更，请重新填写 Secret Key")
		}
		cfg.SecretKey = current.SecretKey
	}
	if cfg.AccessKey == "" {
		cfg.AccessKey = current.AccessKey
	}
	if cfg.AccessKey == "" || cfg.SecretKey == "" {
		return cfg, current, errors.New("请填写 Access Key 与 Secret Key")
	}
	return cfg, current, nil
}

// Save 保存配置。
// 返回的 warning 不为空时保存已成功，但需要提示管理员：改了地址而旧地址上还有录像，
// 这些录像要改回原地址才能回放、删除（不会把当前密钥发往旧地址）
func (s *recordingStorageService) Save(in ObjectStorageInput) (warning string, err error) {
	cfg, current, err := s.merge(in)
	if err != nil {
		return "", err
	}
	if current.Endpoint != "" && cfg.Endpoint != current.Endpoint {
		if n, err := repository.ObjectStorageRepository.CountStoredAt(orgctx.Background(), current.Endpoint); err == nil && n > 0 {
			warning = fmt.Sprintf("原地址 %s 上还有 %d 个录像，改回原地址前无法回放或删除", current.Endpoint, n)
		}
	}
	cfg.Updated = common.NowJsonTime()
	if err := s.encrypt(&cfg, config.GlobalCfg.EncryptionPassword); err != nil {
		return "", err
	}
	if err := repository.ObjectStorageRepository.SaveConfig(orgctx.Background(), &cfg); err != nil {
		return "", err
	}
	s.Wake()
	return warning, nil
}

// errOtherEndpoint 录像存放在与当前配置不同的地址上：当前密钥属于当前地址，不发往别处
func errOtherEndpoint(o model.RecordingObject) error {
	return fmt.Errorf("录像存放在 %s，与当前配置的对象存储地址不同", o.Endpoint)
}

// sameEndpoint 录像是否存放在当前配置的地址上（早期没有记录地址的视为当前地址）
func sameEndpoint(o model.RecordingObject, cfg model.ObjectStorageConfig) bool {
	return o.Endpoint == "" || o.Endpoint == cfg.Endpoint
}

// Test 用提交的参数（密钥留空时沿用已保存的）测试连接：存储桶存在，且能写入、读取、删除一个测试对象
func (s *recordingStorageService) Test(in ObjectStorageInput) error {
	cfg, _, err := s.merge(in)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := s.client(cfg)
	if err != nil {
		return err
	}
	exists, err := client.BucketExists(ctx, cfg.Bucket)
	if err != nil {
		return errors.New("连接对象存储失败：" + storageError(err))
	}
	if !exists {
		return errors.New("存储桶不存在：" + cfg.Bucket)
	}
	key := objectKey(cfg.Prefix, ".bastion-test-"+utils.UUID())
	body := "bastion object storage test"
	if _, err := client.PutObject(ctx, cfg.Bucket, key, strings.NewReader(body), int64(len(body)), minio.PutObjectOptions{ContentType: "text/plain", SendContentMd5: true}); err != nil {
		return errors.New("写入测试对象失败：" + storageError(err))
	}
	defer func() { _ = client.RemoveObject(context.Background(), cfg.Bucket, key, minio.RemoveObjectOptions{}) }()
	info, err := client.StatObject(ctx, cfg.Bucket, key, minio.StatObjectOptions{})
	if err != nil || info.Size != int64(len(body)) {
		return errors.New("读取测试对象失败：" + storageError(err))
	}
	if err := client.RemoveObject(ctx, cfg.Bucket, key, minio.RemoveObjectOptions{}); err != nil {
		return errors.New("删除测试对象失败：" + storageError(err))
	}
	return nil
}

// storageError 对象存储的报错（不含请求签名等细节）
func storageError(err error) string {
	if err == nil {
		return "大小不一致"
	}
	r := minio.ToErrorResponse(err)
	if r.Code != "" {
		if r.Message != "" {
			return r.Code + " " + r.Message
		}
		return r.Code
	}
	return err.Error()
}

func (s *recordingStorageService) client(cfg model.ObjectStorageConfig) (*minio.Client, error) {
	host, secure, err := parseEndpoint(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	tr, err := minio.DefaultTransport(secure)
	if err != nil {
		return nil, err
	}
	if secure && cfg.SkipVerify {
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		tr.TLSClientConfig.InsecureSkipVerify = true
	}
	lookup := minio.BucketLookupAuto
	if cfg.PathStyle {
		lookup = minio.BucketLookupPath
	}
	return minio.New(host, &minio.Options{
		Creds:        credentials.NewStaticV4(cfg.AccessKey, cfg.SecretKey, ""),
		Secure:       secure,
		Region:       cfg.Region,
		BucketLookup: lookup,
		Transport:    tr,
	})
}

func objectKey(prefix string, parts ...string) string {
	key := path.Join(parts...)
	if prefix != "" {
		key = prefix + "/" + key
	}
	return key
}

// recordingFile 会话录像的本地文件：字符终端为 asciicast 文件，guacd 为录像目录下的 recording
func recordingFile(s model.Session) (string, string) {
	if s.Mode == nt.Native || s.Mode == nt.Terminal {
		return s.Recording, "recording.cast"
	}
	return path.Join(s.Recording, "recording"), "recording.guac"
}

// sessionRecordingDir 会话自己的录像目录（录像根目录/会话ID）。会话 ID 不是 UUID 时返回空，避免误删
func sessionRecordingDir(sessionId string) string {
	if _, err := uuid.Parse(sessionId); err != nil {
		return ""
	}
	return path.Join(config.GlobalCfg.Guacd.Recording, sessionId)
}

// insideRecordingDir 文件位于会话自己的录像目录内
func insideRecordingDir(sessionId, file string) bool {
	dir := sessionRecordingDir(sessionId)
	if dir == "" || file == "" {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(file))
	return err == nil && rel != "." && !strings.HasPrefix(rel, "..")
}

// enabled 配置已启用
func (s *recordingStorageService) enabled() (model.ObjectStorageConfig, bool) {
	cfg, ok, err := s.loadConfig()
	if err != nil || !ok || !cfg.Enabled {
		return cfg, false
	}
	return cfg, true
}

// Start 启动后台上传，进程启动时调用一次
func (s *recordingStorageService) Start() {
	s.startOnce.Do(func() {
		go func() {
			ticker := time.NewTicker(time.Minute)
			defer ticker.Stop()
			s.process()
			for {
				select {
				case <-ticker.C:
				case <-s.wake:
				}
				s.process()
			}
		}()
	})
}

// Wake 立即处理一轮（不阻塞）
func (s *recordingStorageService) Wake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// OnSessionClosed 会话结束：有录像且已启用对象存储时排队上传
func (s *recordingStorageService) OnSessionClosed(sessionId string) {
	if _, ok := s.enabled(); !ok {
		return
	}
	sess, err := repository.SessionRepository.FindById(orgctx.Background(), sessionId)
	if err != nil || sess.Status != nt.Disconnected || sess.Recording == "" || sess.Recording == "-" {
		return
	}
	if queued, err := repository.ObjectStorageRepository.Enqueue(orgctx.Background(), sessionId, time.Now().Add(recordingSettle)); err != nil {
		log.Warn("登记录像上传失败", log.String("sessionId", sessionId), log.NamedError("err", err))
	} else if queued {
		time.AfterFunc(recordingSettle+time.Second, s.Wake)
	}
}

// OnSessionDeleted 会话已删除：已上传的远端录像排队删除，未上传的记录直接删掉
func (s *recordingStorageService) OnSessionDeleted(sessionId string) {
	o, err := repository.ObjectStorageRepository.FindObject(orgctx.Background(), sessionId)
	if err != nil {
		return
	}
	if o.ObjectKey == "" {
		_ = repository.ObjectStorageRepository.DeleteObject(orgctx.Background(), sessionId)
		return
	}
	_ = repository.ObjectStorageRepository.UpdateObject(orgctx.Background(), sessionId, map[string]interface{}{
		"status": model.RecordingDeleting, "attempts": 0, "last_error": "", "next_attempt": time.Now(),
	})
	s.Wake()
}

// process 处理到期的上传与删除
func (s *recordingStorageService) process() {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	items, err := repository.ObjectStorageRepository.FindDue(orgctx.Background(), time.Now(), recordingBatch)
	if err != nil || len(items) == 0 {
		return
	}
	cfg, ok, err := s.loadConfig()
	if err != nil || !ok {
		return
	}
	for _, o := range items {
		switch o.Status {
		case model.RecordingDeleting:
			s.deleteRemote(cfg, o)
		case model.RecordingPending:
			if cfg.Enabled {
				s.upload(cfg, o)
			}
		}
	}
}

func backoff(attempts int) time.Duration {
	d := recordingBaseBackoff
	for i := 1; i < attempts && d < recordingMaxBackoff; i++ {
		d *= 2
	}
	return min(d, recordingMaxBackoff)
}

func truncateRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// fail 记录失败并安排重试；giveUp 为 true 时达到次数上限后标记为失败
func (s *recordingStorageService) fail(o model.RecordingObject, err error, giveUp bool) {
	attempts := o.Attempts + 1
	values := map[string]interface{}{
		"attempts":     attempts,
		"last_error":   truncateRunes(err.Error(), 900),
		"next_attempt": time.Now().Add(backoff(attempts)),
	}
	if giveUp && attempts >= recordingMaxAttempts {
		values["status"] = model.RecordingFailed
	}
	log.Warn("录像对象存储处理失败", log.String("sessionId", o.SessionId), log.Int("attempts", attempts), log.NamedError("err", err))
	_ = repository.ObjectStorageRepository.UpdateObject(orgctx.Background(), o.SessionId, values)
}

func (s *recordingStorageService) upload(cfg model.ObjectStorageConfig, o model.RecordingObject) {
	sess, err := repository.SessionRepository.FindById(orgctx.Background(), o.SessionId)
	if err != nil {
		// 会话已不存在：没有可上传的内容
		_ = repository.ObjectStorageRepository.DeleteObject(orgctx.Background(), o.SessionId)
		return
	}
	file, name := recordingFile(sess)
	if !insideRecordingDir(sess.ID, file) {
		s.fail(o, errors.New("录像路径不在会话的录像目录内："+file), true)
		_ = repository.ObjectStorageRepository.UpdateObject(orgctx.Background(), o.SessionId, map[string]interface{}{"status": model.RecordingFailed})
		return
	}
	st, err := os.Stat(file)
	if err != nil {
		s.fail(o, errors.New("本地录像不存在"), true)
		return
	}
	if time.Since(st.ModTime()) < recordingSettle {
		// 仍在写入
		_ = repository.ObjectStorageRepository.UpdateObject(orgctx.Background(), o.SessionId, map[string]interface{}{"next_attempt": time.Now().Add(recordingSettle)})
		return
	}

	sum, size, err := fileSha256(file)
	if err != nil {
		s.fail(o, err, true)
		return
	}
	client, err := s.client(cfg)
	if err != nil {
		s.fail(o, err, true)
		return
	}
	day := sess.ConnectedTime.Time
	if day.IsZero() {
		day = time.Now()
	}
	key := objectKey(cfg.Prefix, "recordings", day.Format("2006/01/02"), sess.ID, name)

	f, err := os.Open(file)
	if err != nil {
		s.fail(o, err, true)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	_, err = client.PutObject(ctx, cfg.Bucket, key, f, size, minio.PutObjectOptions{
		ContentType:    "application/octet-stream",
		UserMetadata:   map[string]string{"session-id": sess.ID},
		SendContentMd5: true,
	})
	_ = f.Close()
	if err != nil {
		s.fail(o, errors.New("上传失败："+storageError(err)), true)
		return
	}
	// 读回校验大小。内容完整性由上传时的 Content-MD5 保证（服务端校验不符会拒绝），
	// 不再比对自己写入的摘要元数据：那只能证明元数据被原样保存，证明不了内容
	info, err := client.StatObject(ctx, cfg.Bucket, key, minio.StatObjectOptions{})
	if err != nil {
		s.fail(o, errors.New("校验失败："+storageError(err)), true)
		return
	}
	if info.Size != size {
		s.fail(o, fmt.Errorf("校验失败：对象大小不一致（本地 %d 字节，远端 %d 字节）", size, info.Size), true)
		return
	}
	// 上传期间会话被删除：删掉刚上传的对象
	if _, err := repository.SessionRepository.FindById(orgctx.Background(), sess.ID); err != nil {
		_ = client.RemoveObject(context.Background(), cfg.Bucket, key, minio.RemoveObjectOptions{})
		_ = repository.ObjectStorageRepository.DeleteObject(orgctx.Background(), o.SessionId)
		return
	}
	localDeleted := false
	if !cfg.KeepLocal {
		if dir := sessionRecordingDir(sess.ID); dir != "" {
			if err := os.RemoveAll(dir); err != nil {
				log.Warn("删除本地录像失败", log.String("sessionId", sess.ID), log.NamedError("err", err))
			} else {
				localDeleted = true
			}
		}
	}
	_ = repository.ObjectStorageRepository.UpdateObject(orgctx.Background(), o.SessionId, map[string]interface{}{
		"status": model.RecordingUploaded, "endpoint": cfg.Endpoint, "bucket": cfg.Bucket, "object_key": key, "size": size, "sha256": sum,
		"last_error": "", "local_deleted": localDeleted, "uploaded_at": time.Now(),
	})
	log.Debug("录像已上传到对象存储", log.String("sessionId", sess.ID), log.String("key", key))
}

func fileSha256(file string) (string, int64, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func (s *recordingStorageService) deleteRemote(cfg model.ObjectStorageConfig, o model.RecordingObject) {
	if !sameEndpoint(o, cfg) {
		// 保留重试：改回原地址后会继续删除
		s.fail(o, errors.New("删除远端录像失败："+errOtherEndpoint(o).Error()), false)
		return
	}
	client, err := s.client(cfg)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		err = client.RemoveObject(ctx, o.Bucket, o.ObjectKey, minio.RemoveObjectOptions{})
		cancel()
	}
	if err != nil {
		// 保留策略要求删除：不放弃，按最长间隔继续重试
		s.fail(o, errors.New("删除远端录像失败："+storageError(err)), false)
		return
	}
	_ = repository.ObjectStorageRepository.DeleteObject(orgctx.Background(), o.SessionId)
}

// RemoteRecording 打开的远端录像
type RemoteRecording struct {
	io.ReadSeekCloser
	Size    int64
	ModTime time.Time
	Name    string
}

// OpenRemote 打开会话已上传的录像；没有已上传的录像时返回 os.ErrNotExist
func (s *recordingStorageService) OpenRemote(ctx context.Context, sessionId string) (*RemoteRecording, error) {
	o, err := repository.ObjectStorageRepository.FindObject(orgctx.Background(), sessionId)
	if err != nil || o.Status != model.RecordingUploaded || o.ObjectKey == "" {
		return nil, os.ErrNotExist
	}
	cfg, ok, err := s.loadConfig()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("对象存储未配置，无法读取已上传的录像")
	}
	if !sameEndpoint(o, cfg) {
		return nil, errors.New("读取远端录像失败：" + errOtherEndpoint(o).Error())
	}
	client, err := s.client(cfg)
	if err != nil {
		return nil, err
	}
	obj, err := client.GetObject(ctx, o.Bucket, o.ObjectKey, minio.GetObjectOptions{})
	if err != nil {
		return nil, errors.New("读取远端录像失败：" + storageError(err))
	}
	info, err := obj.Stat()
	if err != nil {
		_ = obj.Close()
		return nil, errors.New("读取远端录像失败：" + storageError(err))
	}
	return &RemoteRecording{ReadSeekCloser: obj, Size: info.Size, ModTime: info.LastModified, Name: path.Base(o.ObjectKey)}, nil
}

// Uploaded 列表中哪些会话的录像已上传
func (s *recordingStorageService) Uploaded(sessionIds []string) map[string]bool {
	out := map[string]bool{}
	items, err := repository.ObjectStorageRepository.FindObjects(orgctx.Background(), sessionIds)
	if err != nil {
		return out
	}
	for _, o := range items {
		if o.Status == model.RecordingUploaded {
			out[o.SessionId] = true
		}
	}
	return out
}

// Migrate 把已有的本地录像排队上传，并重新排队失败的记录；返回新排队与重试的数量
func (s *recordingStorageService) Migrate() (queued int, retried int64, err error) {
	if _, ok := s.enabled(); !ok {
		return 0, 0, errors.New("请先启用对象存储")
	}
	retried, err = repository.ObjectStorageRepository.RetryFailed(orgctx.Background())
	if err != nil {
		return 0, 0, err
	}
	sessions, err := repository.ObjectStorageRepository.FindUnqueuedRecordings(orgctx.Background())
	if err != nil {
		return 0, retried, err
	}
	for _, sess := range sessions {
		file, _ := recordingFile(sess)
		if !insideRecordingDir(sess.ID, file) || !utils.FileExists(file) {
			continue
		}
		ok, err := repository.ObjectStorageRepository.Enqueue(orgctx.Background(), sess.ID, time.Now())
		if err != nil {
			return queued, retried, err
		}
		if ok {
			queued++
		}
	}
	s.Wake()
	return queued, retried, nil
}

// Status 上传状态汇总与最近的失败
func (s *recordingStorageService) Status() (ObjectStorageStatus, error) {
	counts, err := repository.ObjectStorageRepository.CountByStatus(orgctx.Background())
	if err != nil {
		return ObjectStorageStatus{}, err
	}
	failures, err := repository.ObjectStorageRepository.RecentFailures(orgctx.Background(), 10)
	if err != nil {
		return ObjectStorageStatus{}, err
	}
	if failures == nil {
		failures = []model.RecordingObject{}
	}
	return ObjectStorageStatus{
		Pending: counts[model.RecordingPending], Uploaded: counts[model.RecordingUploaded],
		Failed: counts[model.RecordingFailed], Deleting: counts[model.RecordingDeleting], Failures: failures,
	}, nil
}

// BackupConfig 备份用：解密后的配置；未配置时返回 nil
func (s *recordingStorageService) BackupConfig() (*model.ObjectStorageConfig, error) {
	cfg, ok, err := s.loadConfig()
	if err != nil || !ok {
		return nil, err
	}
	return &cfg, nil
}

// RestoreConfig 恢复备份中的配置（用本实例的密钥重新加密）
func (s *recordingStorageService) RestoreConfig(c context.Context, cfg *model.ObjectStorageConfig) error {
	if cfg == nil {
		return nil
	}
	item := *cfg
	if err := s.encrypt(&item, config.GlobalCfg.EncryptionPassword); err != nil {
		return err
	}
	item.Updated = common.NowJsonTime()
	return repository.ObjectStorageRepository.SaveConfig(c, &item)
}
