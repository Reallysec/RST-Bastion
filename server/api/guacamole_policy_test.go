// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"testing"

	"next-terminal/server/common/guacamole"
	"next-terminal/server/model"
)

// 授权策略的上传、下载、复制、粘贴开关下发给 guacd；资产属性里的同名参数不能放开策略禁止的操作
func TestGuacdConfigEnforcesSessionPolicy(t *testing.T) {
	build := func(s model.Session, attrs map[string]string) map[string]string {
		s.Protocol = "rdp"
		c := guacamole.NewConfiguration()
		GuacamoleApi{}.setConfig(map[string]string{}, s, c)
		GuacamoleApi{}.setAssetConfig(attrs, s, c)
		applySessionPolicy(s, c)
		return c.Parameters
	}
	keys := []string{guacamole.DisableUpload, guacamole.SftpDisableUpload, guacamole.DisableDownload, guacamole.SftpDisableDownload,
		guacamole.DisableCopy, guacamole.DisablePaste}

	// 全部允许：不下发任何禁止参数
	allowed := model.Session{Upload: "1", Download: "1", Copy: "1", Paste: "1"}
	p := build(allowed, nil)
	for _, k := range keys {
		if p[k] != "" {
			t.Errorf("allowed session: %s = %q", k, p[k])
		}
	}

	// 全部禁止，资产属性试图放开：仍然禁止
	denied := model.Session{Upload: "0", Download: "0", Copy: "0", Paste: "0"}
	attrs := map[string]string{
		guacamole.DisableUpload: "false", guacamole.DisableDownload: "false", guacamole.SftpDisableDownload: "false",
		guacamole.DisableCopy: "false", guacamole.DisablePaste: "false",
	}
	p = build(denied, attrs)
	for _, k := range keys {
		if p[k] != "true" {
			t.Errorf("denied session: %s = %q", k, p[k])
		}
	}

	// 上传、下载只有 "1" 表示允许（与文件接口一致）：空值按禁止
	p = build(model.Session{Copy: "1", Paste: "1"}, nil)
	if p[guacamole.DisableUpload] != "true" || p[guacamole.DisableDownload] != "true" || p[guacamole.DisableCopy] != "" {
		t.Fatalf("empty upload/download: %v", p)
	}

	// 只禁下载：上传照常
	p = build(model.Session{Upload: "1", Download: "0", Copy: "1", Paste: "1"}, nil)
	if p[guacamole.DisableUpload] != "" || p[guacamole.DisableDownload] != "true" || p[guacamole.SftpDisableDownload] != "true" {
		t.Fatalf("download only: %v", p)
	}
}
