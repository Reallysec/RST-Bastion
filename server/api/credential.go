// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"next-terminal/server/common"
	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"strconv"
	"strings"

	"next-terminal/server/config"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/labstack/echo/v4"
)

type CredentialApi struct{}

func (api CredentialApi) CredentialAllEndpoint(c echo.Context) error {
	items, err := repository.CredentialRepository.FindByAll(Ctx(c))
	if err != nil {
		return err
	}
	return Success(c, items)
}
func (api CredentialApi) CredentialCreateEndpoint(c echo.Context) error {
	var item model.Credential
	if err := c.Bind(&item); err != nil {
		return err
	}

	account, _ := GetCurrentAccount(c)
	item.Owner = account.ID
	item.ID = utils.UUID()
	item.Created = common.NowJsonTime()

	switch item.Type {
	case nt.Custom:
		item.PrivateKey = "-"
		item.Passphrase = "-"
		if item.Username == "" {
			item.Username = "-"
		}
		if item.Password == "" {
			item.Password = "-"
		}
	case nt.PrivateKey:
		item.Password = "-"
		if item.Username == "" {
			item.Username = "-"
		}
		if item.PrivateKey == "" {
			item.PrivateKey = "-"
		}
		if item.Passphrase == "" {
			item.Passphrase = "-"
		}
	default:
		return Fail(c, -1, "类型错误")
	}

	item.Encrypted = true

	if err := service.CredentialService.Create(Ctx(c), &item); err != nil {
		return err
	}

	return Success(c, maskSecrets(utils.StructToMap(item)))
}

func (api CredentialApi) CredentialPagingEndpoint(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	name := c.QueryParam("name")

	order := c.QueryParam("order")
	field := c.QueryParam("field")

	items, total, err := repository.CredentialRepository.Find(Ctx(c), pageIndex, pageSize, name, order, field)
	if err != nil {
		return err
	}

	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}

func (api CredentialApi) CredentialUpdateEndpoint(c echo.Context) error {
	id := c.Param("id")

	var item model.Credential
	if err := c.Bind(&item); err != nil {
		return err
	}

	// 所有者只能经「更改所有者」接口修改
	item.Owner = ""
	// 改密日志：填写了密码、私钥或口令（留空表示保持原值）才记录
	changedFields := service.SecretFields(item.Password, item.PrivateKey, item.Passphrase)

	// 接口不再返回密钥类字段，编辑时留空表示保持原值
	if existing, err := service.CredentialService.FindByIdAndDecrypt(Ctx(c), id); err == nil && existing.Type == item.Type {
		if item.Password == "" {
			item.Password = existing.Password
		}
		if item.PrivateKey == "" {
			item.PrivateKey = existing.PrivateKey
		}
		if item.Passphrase == "" {
			item.Passphrase = existing.Passphrase
		}
	}

	switch item.Type {
	case nt.Custom:
		item.PrivateKey = "-"
		item.Passphrase = "-"
		if item.Username == "" {
			item.Username = "-"
		}
		if item.Password == "" {
			item.Password = "-"
		}
		if item.Password != "-" {
			encrypted, err := utils.EncryptString(item.Password, config.GlobalCfg.EncryptionPassword)
			if err != nil {
				return err
			}
			item.Password = encrypted
		}
	case nt.PrivateKey:
		item.Password = "-"
		if item.Username == "" {
			item.Username = "-"
		}
		if item.PrivateKey == "" {
			item.PrivateKey = "-"
		}
		if item.PrivateKey != "-" {
			encrypted, err := utils.EncryptString(item.PrivateKey, config.GlobalCfg.EncryptionPassword)
			if err != nil {
				return err
			}
			item.PrivateKey = encrypted
		}
		if item.Passphrase == "" {
			item.Passphrase = "-"
		}
		if item.Passphrase != "-" {
			encrypted, err := utils.EncryptString(item.Passphrase, config.GlobalCfg.EncryptionPassword)
			if err != nil {
				return err
			}
			item.Passphrase = encrypted
		}
	default:
		return Fail(c, -1, "类型错误")
	}
	item.Encrypted = true

	err := repository.CredentialRepository.UpdateById(Ctx(c), &item, id)
	if len(changedFields) > 0 {
		operator, _ := GetCurrentAccount(c)
		service.PasswordChangeLogService.Record(Ctx(c), service.PasswordChange{
			Category: model.PasswordLogCategoryAsset, Action: model.PasswordLogCredential, TargetId: id, TargetName: item.Name,
			AccountName: item.Username, Fields: changedFields, Operator: operator, ClientIP: c.RealIP(), Err: err,
		})
	}
	if err != nil {
		return err
	}

	return Success(c, nil)
}

func (api CredentialApi) CredentialDeleteEndpoint(c echo.Context) error {
	id := c.Param("id")
	split := strings.Split(id, ",")
	for i := range split {
		if err := repository.CredentialRepository.DeleteById(Ctx(c), split[i]); err != nil {
			return err
		}
	}

	return Success(c, nil)
}

func (api CredentialApi) CredentialGetEndpoint(c echo.Context) error {
	id := c.Param("id")

	item, err := service.CredentialService.FindByIdAndDecrypt(Ctx(c), id)
	if err != nil {
		return err
	}

	return Success(c, maskSecrets(utils.StructToMap(item)))
}

func (api CredentialApi) CredentialChangeOwnerEndpoint(c echo.Context) error {
	id := c.Param("id")

	owner := c.QueryParam("owner")
	if err := repository.CredentialRepository.UpdateById(Ctx(c), &model.Credential{Owner: owner}, id); err != nil {
		return err
	}
	return Success(c, "")
}
