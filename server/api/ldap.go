// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
)

// LdapApi LDAP 管理操作
type LdapApi struct{}

type ldapTestRequest struct {
	service.LdapConfig
}

// LdapTestEndpoint 用表单里（可能尚未保存）的配置测试：服务账号绑定 + 按过滤器搜索。
// 绑定密码留空表示使用已保存的密码，但地址、绑定 DN 或 TLS 设置变了时必须重新填写，否则已保存的密码会发往新地址或以明文发送
func (api LdapApi) LdapTestEndpoint(c echo.Context) error {
	var req ldapTestRequest
	if err := c.Bind(&req); err != nil {
		return err
	}
	cfg := req.LdapConfig
	if cfg.BindPassword == "" && cfg.BindDN != "" {
		saved, err := service.LdapService.LoadConfig()
		if err != nil {
			return err
		}
		if saved.URL != cfg.URL || saved.BindDN != cfg.BindDN || saved.StartTLS != cfg.StartTLS || saved.SkipVerify != cfg.SkipVerify {
			return Fail(c, -1, ldapRebindMessage)
		}
		cfg.BindPassword = saved.BindPassword
	}
	r, err := service.LdapService.Test(cfg)
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	return Success(c, r)
}

// LdapSyncEndpoint 立即按已保存的配置同步目录用户
func (api LdapApi) LdapSyncEndpoint(c echo.Context) error {
	r, err := service.LdapService.Sync()
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	return Success(c, r)
}
