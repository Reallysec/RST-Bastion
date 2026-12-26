// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"next-terminal/server/common/maps"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
)

// ObjectStorageApi 录像对象存储设置（S3 兼容）。密钥加密存储，接口只返回是否已设置
type ObjectStorageApi struct{}

func (api ObjectStorageApi) GetEndpoint(c echo.Context) error {
	v, err := service.RecordingStorageService.View()
	if err != nil {
		return err
	}
	return Success(c, v)
}

func (api ObjectStorageApi) UpdateEndpoint(c echo.Context) error {
	var in service.ObjectStorageInput
	if err := c.Bind(&in); err != nil {
		return err
	}
	warning, err := service.RecordingStorageService.Save(in)
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	return Success(c, maps.Map{"warning": warning})
}

func (api ObjectStorageApi) TestEndpoint(c echo.Context) error {
	var in service.ObjectStorageInput
	if err := c.Bind(&in); err != nil {
		return err
	}
	if err := service.RecordingStorageService.Test(in); err != nil {
		return Fail(c, -1, err.Error())
	}
	return Success(c, nil)
}

// MigrateEndpoint 把已有的本地录像排队上传（并重试失败的）
func (api ObjectStorageApi) MigrateEndpoint(c echo.Context) error {
	queued, retried, err := service.RecordingStorageService.Migrate()
	if err != nil {
		return Fail(c, -1, err.Error())
	}
	return Success(c, maps.Map{"queued": queued, "retried": retried})
}

func (api ObjectStorageApi) StatusEndpoint(c echo.Context) error {
	st, err := service.RecordingStorageService.Status()
	if err != nil {
		return err
	}
	return Success(c, st)
}
