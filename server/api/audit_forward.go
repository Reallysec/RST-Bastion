// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
)

type AuditForwardApi struct{}

// 保存「日志外发」设置前检查；关闭时不检查，方便先存一部分
func init() {
	propertyChecks = append(propertyChecks, func(item map[string]interface{}, current map[string]string) string {
		touched := false
		for _, k := range []string{service.PropForwardEnable, service.PropForwardHost, service.PropForwardPort, service.PropForwardProtocol,
			service.PropForwardKinds, service.PropForwardCA} {
			if _, ok := item[k]; ok {
				touched = true
			}
		}
		if !touched {
			return ""
		}
		cfg := service.ForwardConfigFrom(func(k string) string { return effectiveProperty(item, current, k) })
		if !cfg.Enabled {
			return ""
		}
		if err := cfg.ValidateEnabled(); err != nil {
			return err.Error()
		}
		return ""
	})
}

// TestEndpoint 用表单里（可能尚未保存）的配置发送一条测试日志
func (api AuditForwardApi) TestEndpoint(c echo.Context) error {
	var cfg service.ForwardConfig
	if err := c.Bind(&cfg); err != nil {
		return err
	}
	if err := service.AuditForwardService.SendTest(cfg); err != nil {
		return Fail(c, -1, "发送失败："+err.Error())
	}
	return Success(c, nil)
}

func (api AuditForwardApi) StatusEndpoint(c echo.Context) error {
	st, err := service.AuditForwardService.Status()
	if err != nil {
		return err
	}
	return Success(c, st)
}
