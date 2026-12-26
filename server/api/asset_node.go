// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
)

type AssetNodeApi struct{}

type assetNodeInput struct {
	ParentId string `json:"parentId"`
	Name     string `json:"name"`
}

func (api AssetNodeApi) TreeEndpoint(c echo.Context) error {
	items, err := service.AssetNodeService.Tree(Ctx(c))
	if err != nil {
		return err
	}
	return Success(c, items)
}

func (api AssetNodeApi) CreateEndpoint(c echo.Context) error {
	var in assetNodeInput
	if err := c.Bind(&in); err != nil {
		return err
	}
	n, err := service.AssetNodeService.Create(Ctx(c), in.ParentId, in.Name)
	if err != nil {
		return err
	}
	return Success(c, n)
}

func (api AssetNodeApi) UpdateEndpoint(c echo.Context) error {
	var in assetNodeInput
	if err := c.Bind(&in); err != nil {
		return err
	}
	if err := service.AssetNodeService.Update(Ctx(c), c.Param("id"), in.ParentId, in.Name); err != nil {
		return err
	}
	return Success(c, nil)
}

func (api AssetNodeApi) DeleteEndpoint(c echo.Context) error {
	if err := service.AssetNodeService.Delete(Ctx(c), c.Param("id")); err != nil {
		return err
	}
	return Success(c, nil)
}
