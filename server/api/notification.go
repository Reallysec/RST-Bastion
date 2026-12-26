// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"context"
	"next-terminal/server/common/maps"
	"next-terminal/server/license"
	"next-terminal/server/repository"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
)

// pendingApprovals 待用户审批的工单数，由企业版登记
var pendingApprovals = func(context.Context, string) (int64, error) { return 0, nil }

// NotificationApi 站内通知与通知渠道测试
type NotificationApi struct{}

// PagingEndpoint 我的站内通知
func (api NotificationApi) PagingEndpoint(c echo.Context) error {
	u, err := currentUser(c)
	if err != nil {
		return err
	}
	pageIndex, pageSize := pageArgs(c)
	items, total, err := repository.NotificationRepository.Find(Ctx(c), u.ID, pageIndex, pageSize, c.QueryParam("unread") == "true")
	if err != nil {
		return err
	}
	return Success(c, maps.Map{"total": total, "items": items})
}

// UnreadEndpoint 未读通知数与待我审批的工单数（顶栏铃铛轮询）
func (api NotificationApi) UnreadEndpoint(c echo.Context) error {
	u, err := currentUser(c)
	if err != nil {
		return err
	}
	unread, err := repository.NotificationRepository.CountUnread(Ctx(c), u.ID)
	if err != nil {
		return err
	}
	pending, err := pendingApprovals(Ctx(c), u.ID)
	if err != nil {
		return err
	}
	// tickets：是否开通工单审批，未开通时控制台隐藏“我的工单”“待我审批”（普通用户读不到授权状态）
	return Success(c, maps.Map{"unread": unread, "pendingApprovals": pending, "tickets": license.Require(license.FeatureTickets) == nil})
}

// ReadEndpoint 标记已读：ids 为空时全部标记
func (api NotificationApi) ReadEndpoint(c echo.Context) error {
	u, err := currentUser(c)
	if err != nil {
		return err
	}
	var req struct {
		Ids []string `json:"ids"`
	}
	if err := c.Bind(&req); err != nil {
		return err
	}
	if err := repository.NotificationRepository.MarkRead(Ctx(c), u.ID, req.Ids); err != nil {
		return err
	}
	return Success(c, nil)
}

// TestEndpoint 发送测试通知：邮件发到当前管理员的邮箱，Webhook 发到配置的地址
func (api NotificationApi) TestEndpoint(c echo.Context) error {
	u, err := currentUser(c)
	if err != nil {
		return err
	}
	var req struct {
		Channel string `json:"channel"`
	}
	if err := c.Bind(&req); err != nil {
		return err
	}
	if err := service.NotificationService.SendTest(req.Channel, u.Mail); err != nil {
		return Fail(c, -1, "发送失败："+err.Error())
	}
	return Success(c, nil)
}
