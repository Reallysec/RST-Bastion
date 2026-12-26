// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"next-terminal/server/common"
	"next-terminal/server/common/maps"
	"strconv"
	"strings"

	"next-terminal/server/common/term"
	"next-terminal/server/global/gateway"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/labstack/echo/v4"
)

type AccessGatewayApi struct{}

func (api AccessGatewayApi) AccessGatewayCreateEndpoint(c echo.Context) error {
	var item model.AccessGateway
	if err := c.Bind(&item); err != nil {
		return err
	}

	item.ID = utils.UUID()
	item.Created = common.NowJsonTime()

	// 加密入库并连接网关
	if err := service.GatewayService.Create(Ctx(c), &item); err != nil {
		return err
	}
	return Success(c, "")
}

func (api AccessGatewayApi) AccessGatewayAllEndpoint(c echo.Context) error {
	gateways, err := repository.GatewayRepository.FindAll(Ctx(c))
	if err != nil {
		return err
	}
	items := make([]maps.Map, len(gateways))
	for i, e := range gateways {
		items[i] = maps.Map{
			"id":   e.ID,
			"name": e.Name,
		}
	}
	return Success(c, items)
}

func (api AccessGatewayApi) AccessGatewayPagingEndpoint(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	ip := c.QueryParam("ip")
	name := c.QueryParam("name")

	order := c.QueryParam("order")
	field := c.QueryParam("field")

	items, total, err := repository.GatewayRepository.Find(Ctx(c), pageIndex, pageSize, ip, name, order, field)
	if err != nil {
		return err
	}
	for i := 0; i < len(items); i++ {
		g := gateway.GlobalGatewayManager.GetById(items[i].ID)
		if g != nil {
			items[i].Connected, items[i].Message = g.Status()
		}
	}

	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}

func (api AccessGatewayApi) AccessGatewayUpdateEndpoint(c echo.Context) error {
	id := c.Param("id")

	var item model.AccessGateway
	if err := c.Bind(&item); err != nil {
		return err
	}

	// 密钥字段留空表示保持原值
	if err := service.GatewayService.UpdateById(Ctx(c), &item, id); err != nil {
		return err
	}
	return Success(c, nil)
}

func (api AccessGatewayApi) AccessGatewayDeleteEndpoint(c echo.Context) error {
	ids := c.Param("id")
	split := strings.Split(ids, ",")
	for i := range split {
		id := split[i]
		if err := repository.GatewayRepository.DeleteById(Ctx(c), id); err != nil {
			return err
		}
		service.GatewayService.DisconnectById(id)
		_ = service.KnownHostService.Reset(Ctx(c), term.GatewayHostKeyID(id))
	}
	return Success(c, nil)
}

func (api AccessGatewayApi) AccessGatewayGetEndpoint(c echo.Context) error {
	id := c.Param("id")

	item, err := repository.GatewayRepository.FindById(Ctx(c), id)
	if err != nil {
		return err
	}
	// 密钥不返回给浏览器，只返回是否已设置
	return Success(c, maskSecrets(utils.StructToMap(item)))
}

// AccessGatewayHostKeyEndpoint 查看记录的 SSH 主机密钥（未连接过时返回 null）及最近一次不一致的情况
func (api AccessGatewayApi) AccessGatewayHostKeyEndpoint(c echo.Context) error {
	id := c.Param("id")
	if _, err := repository.GatewayRepository.FindById(Ctx(c), id); err != nil {
		return err
	}
	if known, ok := service.KnownHostService.Get(term.GatewayHostKeyID(id)); ok {
		return Success(c, known)
	}
	return Success(c, nil)
}

// AccessGatewayResetHostKeyEndpoint 清除记录的 SSH 主机密钥，并断开现有连接，下次连接时重新记录
func (api AccessGatewayApi) AccessGatewayResetHostKeyEndpoint(c echo.Context) error {
	id := c.Param("id")
	if err := service.KnownHostService.Reset(Ctx(c), term.GatewayHostKeyID(id)); err != nil {
		return err
	}
	service.GatewayService.DisconnectById(id)
	return Success(c, nil)
}
