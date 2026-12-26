// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package sshd

import (
	"io"
	"os"
	"slices"
	"strings"

	"next-terminal/server/common/nt"
	"next-terminal/server/config"
	"next-terminal/server/i18n"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/service"

	"github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"
)

// ctxDirectAsset 直连的资产名（ssh 用户名@资产名@堡垒机）
const ctxDirectAsset = "directAsset"

// assetMenuSize 资产菜单一屏显示的条数
const assetMenuSize = 15

// splitDirectLogin 资产名里可以有 @，所以只按第一个 @ 切分
func splitDirectLogin(raw string) (username, assetName string) {
	username, assetName, _ = strings.Cut(raw, "@")
	return username, assetName
}

func loginUsername(raw string) string {
	username, _ := splitDirectLogin(raw)
	return username
}

func directAssetOf(ctx ssh.Context) string {
	name, _ := ctx.Value(ctxDirectAsset).(string)
	return name
}

// directConnect 直接接入指定名称的资产，会话结束即返回
func (gui Gui) directConnect(sess ssh.Session, user model.User, assetName string) {
	ctx := gui.defaultOrgCtx(&user)
	asset, err := service.WorkerService.FindMyAssetByName(ctx, assetName, nt.SSH, user.ID)
	if err != nil {
		_, _ = io.WriteString(sess, i18n.T("未找到对应资产")+"\n")
		return
	}
	if err := gui.createSession(ctx, sess, asset.ID, user.ID); err != nil {
		_, _ = io.WriteString(sess, i18n.Msg(err.Error())+"\r\n")
	}
}

func sortAssetsByName(assets []model.AssetForPage) {
	slices.SortStableFunc(assets, func(a, b model.AssetForPage) int {
		return strings.Compare(a.Name, b.Name)
	})
}

// findAuthorizedKeyComment 在 authorized_keys 文件里查找公钥，返回它的注释
func findAuthorizedKeyComment(key ssh.PublicKey) (string, bool) {
	if key == nil || config.GlobalCfg.Sshd == nil || config.GlobalCfg.Sshd.AuthorizedKeys == "" {
		return "", false
	}
	file := config.GlobalCfg.Sshd.AuthorizedKeys
	data, err := os.ReadFile(file)
	if err != nil {
		log.Warn("读取 authorized_keys 文件失败", log.String("file", file), log.NamedError("err", err))
		return "", false
	}
	// 逐行解析：一次解析整个文件时，无法区分被跳过的坏行
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		candidate, comment, _, _, err := gossh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			continue
		}
		if ssh.KeysEqual(candidate, key) {
			return strings.TrimSpace(comment), true
		}
	}
	return "", false
}
