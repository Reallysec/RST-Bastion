// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"path"
	"strings"
	"testing"
	"time"

	"next-terminal/server/config"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

func TestParseEndpoint(t *testing.T) {
	cases := []struct {
		in     string
		host   string
		secure bool
		ok     bool
	}{
		{"s3.amazonaws.com", "s3.amazonaws.com", true, true},
		{"http://minio:9000", "minio:9000", false, true},
		{"https://oss-cn-hangzhou.aliyuncs.com/", "oss-cn-hangzhou.aliyuncs.com", true, true},
		{"https://minio/bucket", "", false, false},
		{"ftp://minio", "", false, false},
		{"https://u:p@minio", "", false, false},
		{"", "", false, false},
	}
	for _, c := range cases {
		host, secure, err := parseEndpoint(c.in)
		if (err == nil) != c.ok || host != c.host || secure != c.secure {
			t.Errorf("parseEndpoint(%q) = %q %v %v", c.in, host, secure, err)
		}
	}
}

func TestCleanPrefixAndPaths(t *testing.T) {
	if p, err := cleanPrefix("/bastion/rec/"); err != nil || p != "bastion/rec" {
		t.Fatalf("got %q %v", p, err)
	}
	for _, bad := range []string{"a/../b", "a//b", "./a"} {
		if _, err := cleanPrefix(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if objectKey("p", "recordings", "2026/12/04", "id", "recording.cast") != "p/recordings/2026/12/04/id/recording.cast" {
		t.Fatal("object key")
	}
	id := utils.UUID()
	root := config.GlobalCfg.Guacd.Recording
	if !insideRecordingDir(id, path.Join(root, id, "recording")) {
		t.Fatal("recording inside own dir rejected")
	}
	if insideRecordingDir(id, path.Join(root, "other", "recording")) || insideRecordingDir("../x", path.Join(root, "x")) || insideRecordingDir(id, path.Join(root, id)) {
		t.Fatal("path outside session dir accepted")
	}
	if backoff(1) != 30*time.Second || backoff(2) != time.Minute || backoff(30) != recordingMaxBackoff {
		t.Fatal("backoff")
	}
	if maskKey("AKIAIOSFODNN7EXAMPLE") != "AKIA****MPLE" || maskKey("short") != "*****" {
		t.Fatal("mask")
	}
}

func TestObjectStorageConfigSecrets(t *testing.T) {
	db := tdb()
	db.Where("1 = 1").Delete(&model.ObjectStorageConfig{})
	t.Cleanup(func() { db.Where("1 = 1").Delete(&model.ObjectStorageConfig{}) })

	in := ObjectStorageInput{Endpoint: "http://minio:9000", Bucket: "rec", AccessKey: "AKIAIOSFODNN7EXAMPLE", SecretKey: "s3cr3t-value", PathStyle: true}
	if _, err := RecordingStorageService.Save(in); err != nil {
		t.Fatal(err)
	}
	// 加密存储
	var stored model.ObjectStorageConfig
	db.First(&stored)
	if strings.Contains(stored.SecretKey, "s3cr3t") || strings.Contains(stored.AccessKey, "AKIA") || stored.SecretKey == "" {
		t.Fatalf("secrets stored in plain text: %+v", stored)
	}
	// 接口不返回密钥
	v, err := RecordingStorageService.View()
	if err != nil || !v.SecretKeySet || !v.AccessKeySet || v.AccessKey != "AKIA****MPLE" || v.Endpoint != "http://minio:9000" {
		t.Fatalf("view %+v %v", v, err)
	}
	// 密钥留空沿用旧值
	in.SecretKey, in.AccessKey, in.Prefix = "", "", "bastion"
	if _, err := RecordingStorageService.Save(in); err != nil {
		t.Fatal(err)
	}
	cfg, _, _ := RecordingStorageService.loadConfig()
	if cfg.SecretKey != "s3cr3t-value" || cfg.Prefix != "bastion" {
		t.Fatalf("secret not kept: %+v", cfg)
	}
	// 地址变了而密钥留空：拒绝，避免把旧密钥发往新地址
	in.Endpoint = "https://evil.example.com"
	if _, err := RecordingStorageService.Save(in); err == nil {
		t.Fatal("endpoint change with kept secret accepted")
	}
	in.Endpoint = "http://minio:9000"
	in.SkipVerify = true
	if _, err := RecordingStorageService.Save(in); err == nil {
		t.Fatal("disabling TLS verification with kept secret accepted")
	}
	in.SkipVerify = false
	in.Enabled = true
	if _, err := RecordingStorageService.Save(in); err != nil {
		t.Fatal(err)
	}
	if _, ok := RecordingStorageService.enabled(); !ok {
		t.Fatal("object storage not enabled")
	}
}

func TestRecordingObjectQueue(t *testing.T) {
	ctx := tctx
	id := utils.UUID()
	t.Cleanup(func() { _ = repository.ObjectStorageRepository.DeleteObject(ctx, id) })
	ok, err := repository.ObjectStorageRepository.Enqueue(ctx, id, time.Now().Add(-time.Second))
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if ok, _ := repository.ObjectStorageRepository.Enqueue(ctx, id, time.Now()); ok {
		t.Fatal("enqueue should be idempotent")
	}
	due, err := repository.ObjectStorageRepository.FindDue(ctx, time.Now(), 100)
	found := false
	for _, o := range due {
		found = found || o.SessionId == id
	}
	if err != nil || !found {
		t.Fatal("queued recording is not due", err)
	}
	// 没上传过的记录随会话删除直接删掉
	RecordingStorageService.OnSessionDeleted(id)
	if _, err := repository.ObjectStorageRepository.FindObject(ctx, id); err == nil {
		t.Fatal("pending record survived session deletion")
	}
	// 已上传的远端对象排队删除
	_, _ = repository.ObjectStorageRepository.Enqueue(ctx, id, time.Now())
	_ = repository.ObjectStorageRepository.UpdateObject(ctx, id, map[string]interface{}{"status": model.RecordingUploaded, "bucket": "b", "object_key": "k"})
	if !RecordingStorageService.Uploaded([]string{id})[id] {
		t.Fatal("uploaded recording not reported")
	}
	RecordingStorageService.OnSessionDeleted(id)
	o, err := repository.ObjectStorageRepository.FindObject(ctx, id)
	if err != nil || o.Status != model.RecordingDeleting {
		t.Fatalf("uploaded object not queued for deletion: %+v %v", o, err)
	}
}

// L5：录像按上传时的地址读取、删除；改地址时提示旧地址上的录像，且不把当前密钥发往旧地址
func TestRecordingObjectEndpointPinned(t *testing.T) {
	ctx := tctx
	db := tdb()
	db.Where("1 = 1").Delete(&model.ObjectStorageConfig{})
	t.Cleanup(func() { db.Where("1 = 1").Delete(&model.ObjectStorageConfig{}) })

	in := ObjectStorageInput{Endpoint: "http://old-store:9000", Bucket: "rec", AccessKey: "AK-old", SecretKey: "sk-old", PathStyle: true}
	if _, err := RecordingStorageService.Save(in); err != nil {
		t.Fatal(err)
	}
	id := utils.UUID()
	if _, err := repository.ObjectStorageRepository.Enqueue(ctx, id, time.Now()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.ObjectStorageRepository.DeleteObject(ctx, id) })
	_ = repository.ObjectStorageRepository.UpdateObject(ctx, id, map[string]interface{}{
		"status": model.RecordingUploaded, "endpoint": "http://old-store:9000", "bucket": "rec", "object_key": "recordings/x/recording.cast",
	})

	// 改到新地址（重新填写了密钥）：保存成功，但提示旧地址上还有录像
	in = ObjectStorageInput{Endpoint: "http://new-store:9000", Bucket: "rec2", AccessKey: "AK-new", SecretKey: "sk-new", PathStyle: true}
	warning, err := RecordingStorageService.Save(in)
	if err != nil || !strings.Contains(warning, "old-store") {
		t.Fatalf("warning %q err %v", warning, err)
	}
	// 读取旧地址上的录像：不连接新地址，也不把新密钥发往旧地址
	if _, err := RecordingStorageService.OpenRemote(ctx, id); err == nil || !strings.Contains(err.Error(), "old-store") {
		t.Fatalf("open: %v", err)
	}
	// 删除同样不会用新配置去删，保留重试
	o, _ := repository.ObjectStorageRepository.FindObject(ctx, id)
	cfg, _, _ := RecordingStorageService.loadConfig()
	RecordingStorageService.deleteRemote(cfg, o)
	o, _ = repository.ObjectStorageRepository.FindObject(ctx, id)
	if o.SessionId != id || !strings.Contains(o.LastError, "old-store") || o.Status == model.RecordingFailed {
		t.Fatalf("delete against another endpoint: %+v", o)
	}
	// 没有录像时改地址不提示
	_ = repository.ObjectStorageRepository.DeleteObject(ctx, id)
	in.Endpoint, in.SecretKey = "http://third:9000", "sk-3"
	if warning, err := RecordingStorageService.Save(in); err != nil || warning != "" {
		t.Fatalf("unexpected warning %q %v", warning, err)
	}
}
