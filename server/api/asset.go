// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"bufio"
	"context"
	"encoding/csv"
	"errors"
	"strconv"
	"strings"

	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/term"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/service"
	"next-terminal/server/utils"

	"github.com/labstack/echo/v4"
)

type AssetApi struct{}

func (assetApi AssetApi) AssetCreateEndpoint(c echo.Context) error {
	m := maps.Map{}
	if err := c.Bind(&m); err != nil {
		return err
	}

	account, _ := GetCurrentAccount(c)
	m["owner"] = account.ID

	if err := service.AssetService.CheckBindings(Ctx(c), account.ID, m, nil); err != nil {
		return err
	}
	if _, err := service.AssetService.Create(Ctx(c), m); err != nil {
		return err
	}

	return Success(c, nil)
}

func (assetApi AssetApi) AssetImportEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)

	file, err := c.FormFile("file")
	if err != nil {
		return err
	}

	src, err := file.Open()
	if err != nil {
		return err
	}

	defer func() {
		_ = src.Close()
	}()
	reader := csv.NewReader(bufio.NewReader(src))
	// 标签列可选，各行列数允许不同
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil {
		return err
	}

	total := len(records)
	if total == 0 {
		return errors.New("csv数据为空")
	}
	var successCount = 0
	var errorCount = 0
	m := echo.Map{}

	// Excel 等工具保存的 UTF-8 CSV 带 BOM，会粘在第一个单元格上
	if len(records[0]) > 0 {
		records[0][0] = strings.TrimPrefix(records[0][0], string(rune(0xFEFF)))
	}

	for i := 0; i < total; i++ {
		record := records[i]
		if msg := validateImportRecord(record); msg != "" {
			errorCount++
			m[strconv.Itoa(i)] = msg
			continue
		}
		port, _ := strconv.Atoi(strings.TrimSpace(record[3]))
		asset := maps.Map{
			"id":          utils.UUID(),
			"name":        record[0],
			"protocol":    record[1],
			"ip":          record[2],
			"port":        port,
			"accountType": nt.Custom,
			"username":    record[4],
			"password":    record[5],
			"privateKey":  record[6],
			"passphrase":  record[7],
			"Description": record[8],
			"owner":       account.ID,
		}

		if record[6] != "" {
			asset["accountType"] = nt.PrivateKey
		}

		if len(record) >= 10 {
			tags := strings.ReplaceAll(record[9], "|", ",")
			asset["tags"] = tags
		}

		_, err := service.AssetService.Create(Ctx(c), asset)
		if err != nil {
			errorCount++
			m[strconv.Itoa(i)] = err.Error()
		} else {
			successCount++
		}
	}

	return Success(c, echo.Map{
		"successCount": successCount,
		"errorCount":   errorCount,
		"data":         m,
	})
}

// validateImportRecord 校验一行 CSV：名称,协议,地址,端口,账号,密码,私钥,私钥密码,备注[,标签]
func validateImportRecord(record []string) string {
	if len(record) < 9 {
		return "列数不足，至少需要 9 列"
	}
	if strings.TrimSpace(record[0]) == "" {
		return "名称不能为空"
	}
	switch record[1] {
	case nt.SSH, nt.RDP, nt.VNC, nt.Telnet, nt.K8s:
	default:
		return "不支持的协议：" + record[1]
	}
	if strings.TrimSpace(record[2]) == "" {
		return "地址不能为空"
	}
	if port, err := strconv.Atoi(strings.TrimSpace(record[3])); err != nil || port < 1 || port > 65535 {
		return "端口必须是 1-65535 之间的数字"
	}
	return ""
}

// checkOwner 确认新所有者是存在的用户，避免写入无主数据
func checkOwner(owner string) error {
	if owner == "" {
		return errors.New("请选择新的所有者")
	}
	if _, err := repository.UserRepository.FindById(context.Background(), owner); err != nil {
		return errors.New("用户不存在")
	}
	return nil
}

func (assetApi AssetApi) AssetPagingEndpoint(c echo.Context) error {
	pageIndex, _ := strconv.Atoi(c.QueryParam("pageIndex"))
	pageSize, _ := strconv.Atoi(c.QueryParam("pageSize"))
	name := c.QueryParam("name")
	protocol := c.QueryParam("protocol")
	tags := c.QueryParam("tags")
	ip := c.QueryParam("ip")
	port := c.QueryParam("port")
	active := c.QueryParam("active")

	order := c.QueryParam("order")
	field := c.QueryParam("field")

	// 按节点筛选（含子节点）；nil 表示不限
	var assetIds []string
	if nodeId := c.QueryParam("nodeId"); nodeId != "" {
		ids, err := service.AssetNodeService.AssetIdsUnder(Ctx(c), nodeId)
		if err != nil {
			return err
		}
		assetIds = append(make([]string, 0, len(ids)), ids...)
	}
	items, total, err := repository.AssetRepository.Find(Ctx(c), pageIndex, pageSize, name, c.QueryParam("keyword"), protocol, tags, ip, port, active, order, field, assetIds)
	if err != nil {
		return err
	}

	return Success(c, maps.Map{
		"total": total,
		"items": items,
	})
}

func (assetApi AssetApi) AssetAllEndpoint(c echo.Context) error {
	protocol := c.QueryParam("protocol")
	assets, err := repository.AssetRepository.FindByProtocol(Ctx(c), protocol)
	if err != nil {
		return err
	}
	items := make([]maps.Map, len(assets))
	for i, e := range assets {
		items[i] = maps.Map{
			"id":   e.ID,
			"name": e.Name,
		}
	}
	return Success(c, items)
}

func (assetApi AssetApi) AssetUpdateEndpoint(c echo.Context) error {
	id := c.Param("id")
	m := maps.Map{}
	if err := c.Bind(&m); err != nil {
		return err
	}
	account, _ := GetCurrentAccount(c)
	existing, err := service.AssetService.FindByIdAndDecrypt(Ctx(c), id)
	if err != nil {
		return err
	}
	// 改密日志：编辑时填写了密码、私钥或口令（留空表示保持原值）才记录
	str := func(k string) string { v, _ := m[k].(string); return v }
	record := func(err error) {
		fields := service.SecretFields(str("password"), str("privateKey"), str("passphrase"))
		if len(fields) == 0 {
			return
		}
		username := str("username")
		if username == "" {
			username = existing.Username
		}
		service.PasswordChangeLogService.Record(Ctx(c), service.PasswordChange{
			Category: model.PasswordLogCategoryAsset, Action: model.PasswordLogAssetEdit, TargetId: id, TargetName: existing.Name,
			AccountName: username, Fields: fields, Operator: account, ClientIP: c.RealIP(), Err: err,
		})
	}
	if err := service.AssetService.CheckBindings(Ctx(c), account.ID, m, &existing); err != nil {
		record(err)
		return err
	}
	if err := service.AssetService.UpdateById(Ctx(c), id, m); err != nil {
		record(err)
		return err
	}
	record(nil)
	return Success(c, nil)
}

func (assetApi AssetApi) AssetDeleteEndpoint(c echo.Context) error {
	id := c.Param("id")
	split := strings.Split(id, ",")
	for i := range split {
		if err := service.AssetService.DeleteById(Ctx(c), split[i]); err != nil {
			return err
		}
	}

	return Success(c, nil)
}

func (assetApi AssetApi) AssetGetEndpoint(c echo.Context) (err error) {
	id := c.Param("id")

	var item model.Asset
	if item, err = service.AssetService.FindByIdAndDecrypt(Ctx(c), id); err != nil {
		return err
	}
	attributeMap, err := repository.AssetRepository.FindAssetAttrMapByAssetId(Ctx(c), id)
	if err != nil {
		return err
	}
	itemMap := utils.StructToMap(item)
	itemMap = maskSecrets(itemMap)
	for key := range attributeMap {
		itemMap[key] = attributeMap[key]
	}
	for _, name := range nt.SecretAttributeNames {
		if attributeMap[name] != "" {
			itemMap[name] = ""
			itemMap[name+"Set"] = true
		}
	}
	if nodeIds, err := repository.AssetNodeRepository.FindNodeIdsByAssetId(Ctx(c), id); err == nil {
		itemMap["nodeIds"] = nodeIds
	}

	return Success(c, itemMap)
}

func (assetApi AssetApi) AssetTcpingEndpoint(c echo.Context) (err error) {
	id := c.Param("id")

	var item model.Asset
	if item, err = repository.AssetRepository.FindById(Ctx(c), id); err != nil {
		return err
	}

	active, err := service.AssetService.CheckStatus(&item, item.IP, item.Port)

	var message = ""
	if err != nil {
		message = err.Error()
	}
	if err := repository.AssetRepository.UpdateActiveById(Ctx(c), active, message, item.ID); err != nil {
		return err
	}

	return Success(c, maps.Map{
		"active":  active,
		"message": message,
	})
}

func (assetApi AssetApi) AssetTagsEndpoint(c echo.Context) (err error) {
	var items []string
	if items, err = repository.AssetRepository.FindTags(Ctx(c)); err != nil {
		return err
	}
	return Success(c, items)
}

func (assetApi AssetApi) AssetChangeOwnerEndpoint(c echo.Context) (err error) {
	id := c.Param("id")

	owner := c.QueryParam("owner")
	if err := checkOwner(owner); err != nil {
		return Fail(c, -1, err.Error())
	}
	if err := repository.AssetRepository.UpdateById(Ctx(c), &model.Asset{Owner: owner}, id); err != nil {
		return err
	}
	return Success(c, "")
}

// AssetHostKeyEndpoint 查看记录的 SSH 主机密钥（未连接过时返回 null）及最近一次不一致的情况
func (assetApi AssetApi) AssetHostKeyEndpoint(c echo.Context) error {
	id := c.Param("id")
	if _, err := repository.AssetRepository.FindById(Ctx(c), id); err != nil {
		return err
	}
	if known, ok := service.KnownHostService.Get(term.AssetHostKeyID(id)); ok {
		return Success(c, known)
	}
	return Success(c, nil)
}

// AssetResetHostKeyEndpoint 清除记录的 SSH 主机密钥（目标机重装、更换密钥后），下次连接时重新记录
func (assetApi AssetApi) AssetResetHostKeyEndpoint(c echo.Context) error {
	id := c.Param("id")
	if _, err := repository.AssetRepository.FindById(Ctx(c), id); err != nil {
		return err
	}
	if err := service.KnownHostService.Reset(Ctx(c), term.AssetHostKeyID(id)); err != nil {
		return err
	}
	return Success(c, nil)
}
