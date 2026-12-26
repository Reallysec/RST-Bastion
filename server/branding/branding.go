// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package branding

import (
	"fmt"
	"time"
)

// Name 产品名称：Web 标题、邮件发件人、内置 SSH 服务欢迎语都使用它。前端对应 web-next/src/config/brand.ts。
var Name = "RST Bastion"
var Copyright = fmt.Sprintf("Copyright © %d %s", time.Now().Year(), Name)

// SourceURL 社区版的源码地址，显示在控制台的用户菜单里。AGPL-3.0 第 13 条要求向网络用户提供所运行版本的源码：
// 修改后对外提供服务时，改成你自己的源码地址。
var SourceURL = "https://github.com/Reallysec/RST-Bastion"
var Banner = `
 ____            _   _
| __ )  __ _ ___| |_(_) ___  _ __
|  _ \ / _' / __| __| |/ _ \| '_ \
| |_) | (_| \__ \ |_| | (_) | | | |
|____/ \__,_|___/\__|_|\___/|_| |_|
`

// Version 数据库结构版本，service/migrate.go 用它判断是否需要迁移，不随产品更名改变。
var Version = `v1.3.9`
var Hi = Banner + Version + "\n"

// Release 产品发布版本号（语义化版本，如 1.4.0），打包时注入：
// -ldflags "-X next-terminal/server/branding.Release=1.4.0"。
// 在线更新按它比较新旧；未注入时是 "dev"，不做更新检查。和上面的数据库结构版本 Version 是两回事。
var Release = "dev"

// ReleaseSourceURL 所运行版本的源码地址；未注入版本号的构建返回仓库首页
func ReleaseSourceURL() string {
	if Release == "dev" {
		return SourceURL
	}
	return SourceURL + "/tree/v" + Release
}
