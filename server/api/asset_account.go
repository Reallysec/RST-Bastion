// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
)

type AssetAccountApi struct{}

func (api AssetAccountApi) ListEndpoint(c echo.Context) error {
	items, err := service.AssetAccountService.List(Ctx(c), c.Param("id"))
	if err != nil {
		return err
	}
	return Success(c, items)
}

func (api AssetAccountApi) CreateEndpoint(c echo.Context) error {
	var item model.AssetAccount
	if err := c.Bind(&item); err != nil {
		return err
	}
	account, _ := GetCurrentAccount(c)
	if err := service.AssetAccountService.Create(Ctx(c), account.ID, c.Param("id"), &item); err != nil {
		return err
	}
	return Success(c, nil)
}

func (api AssetAccountApi) UpdateEndpoint(c echo.Context) error {
	var item model.AssetAccount
	if err := c.Bind(&item); err != nil {
		return err
	}
	account, _ := GetCurrentAccount(c)
	fields := service.SecretFields(item.Password, item.PrivateKey, item.Passphrase)
	err := service.AssetAccountService.Update(Ctx(c), account.ID, c.Param("id"), c.Param("accountId"), &item)
	// 改密日志：填写了密码、私钥或口令（留空表示保持原值）才记录
	if len(fields) > 0 {
		assetName := c.Param("id")
		if a, e := repository.AssetRepository.FindById(Ctx(c), c.Param("id")); e == nil {
			assetName = a.Name
		}
		service.PasswordChangeLogService.Record(Ctx(c), service.PasswordChange{
			Category: model.PasswordLogCategoryAsset, Action: model.PasswordLogAccount, TargetId: c.Param("accountId"), TargetName: assetName,
			AccountName: item.Username, Fields: fields, Operator: account, ClientIP: c.RealIP(), Err: err,
		})
	}
	if err != nil {
		return err
	}
	return Success(c, nil)
}

func (api AssetAccountApi) DeleteEndpoint(c echo.Context) error {
	if err := service.AssetAccountService.Delete(Ctx(c), c.Param("id"), c.Param("accountId")); err != nil {
		return err
	}
	return Success(c, nil)
}

// OptionsEndpoint 接入前选择账号：当前用户在该资产上可用的账号（不含密钥）
func (api AssetAccountApi) OptionsEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	asset, err := repository.AssetRepository.FindById(Ctx(c), c.Param("id"))
	if err != nil {
		return err
	}
	items, err := service.AssetAccountService.Options(Ctx(c), account, &asset)
	if err != nil {
		return err
	}
	return Success(c, items)
}
