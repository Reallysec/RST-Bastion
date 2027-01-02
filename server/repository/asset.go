// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"next-terminal/server/common"
	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"next-terminal/server/config"
	"next-terminal/server/model"
	"next-terminal/server/utils"

	"gorm.io/gorm"
)

var AssetRepository = new(assetRepository)

// likeEscaper 让搜索词里的 % 和 _ 按字面匹配。转义符用 !，因为 SQLite 和 MySQL 对反斜杠的处理不同。
var likeEscaper = strings.NewReplacer("!", "!!", "%", "!%", "_", "!_")

type assetRepository struct {
	baseRepository
}

func (r assetRepository) FindAll(c context.Context) (o []model.Asset, err error) {
	err = r.GetDB(c).Find(&o).Error
	return
}

func (r assetRepository) FindByIds(c context.Context, assetIds []string) (o []model.Asset, err error) {
	err = r.GetDB(c).Where("id in ?", assetIds).Find(&o).Error
	return
}

func (r assetRepository) FindByProtocol(c context.Context, protocol string) (o []model.Asset, err error) {
	db := r.GetDB(c)
	if protocol != "" {
		db = db.Where("protocol = ?", protocol)
	}
	err = db.Order("name asc").Find(&o).Error
	return
}

func (r assetRepository) FindByProtocolAndIds(c context.Context, protocol string, assetIds []string) (o []model.Asset, err error) {
	err = r.GetDB(c).Where("protocol = ? and id in ?", protocol, assetIds).Find(&o).Error
	return
}

// FindByNameAndProtocolAndIds 在指定的资产里按名称、协议查找；同名时按创建时间排序，保证每次取到同一个
func (r assetRepository) FindByNameAndProtocolAndIds(c context.Context, name, protocol string, assetIds []string) (o []model.Asset, err error) {
	err = r.GetDB(c).Where("name = ? and protocol = ? and id in ?", name, protocol, assetIds).Order("created asc, id asc").Find(&o).Error
	return
}

func (r assetRepository) Find(c context.Context, pageIndex, pageSize int, name, keyword, protocol, tags, ip, port, active, order, field string, assetIds []string) (o []model.AssetForPage, total int64, err error) {
	db := r.GetDB(c).Table("assets").Select("assets.id,assets.name,assets.ip,assets.port,assets.protocol,assets.active,assets.active_message,assets.owner,assets.created,assets.last_access_time,assets.tags,assets.description, users.nickname as owner_name").Joins("left join users on assets.owner = users.id")
	dbCounter := r.GetDB(c).Table("assets")

	if len(name) > 0 {
		db = db.Where("assets.name like ?", "%"+name+"%")
		dbCounter = dbCounter.Where("assets.name like ?", "%"+name+"%")
	}

	// keyword 同时匹配名称和地址。name 与 ip 仍是各自的条件，避免把旧的精确筛选改成“或”。
	if len(keyword) > 0 {
		like := "%" + likeEscaper.Replace(keyword) + "%"
		db = db.Where("(assets.name like ? escape '!' or assets.ip like ? escape '!')", like, like)
		dbCounter = dbCounter.Where("(assets.name like ? escape '!' or assets.ip like ? escape '!')", like, like)
	}

	if len(ip) > 0 {
		db = db.Where("assets.ip like ?", "%"+ip+"%")
		dbCounter = dbCounter.Where("assets.ip like ?", "%"+ip+"%")
	}

	if len(port) > 0 {
		db = db.Where("assets.port = ?", port)
		dbCounter = dbCounter.Where("assets.port = ?", port)
	}

	if len(protocol) > 0 {
		db = db.Where("assets.protocol = ?", protocol)
		dbCounter = dbCounter.Where("assets.protocol = ?", protocol)
	}

	if len(tags) > 0 {
		tagArr := strings.Split(tags, ",")
		for i := range tagArr {
			if config.GlobalCfg.DB == "sqlite" {
				db = db.Where("(',' || assets.tags || ',') LIKE ?", "%,"+tagArr[i]+",%")
				dbCounter = dbCounter.Where("(',' || assets.tags || ',') LIKE ?", "%,"+tagArr[i]+",%")
			} else {
				db = db.Where("find_in_set(?, assets.tags)", tagArr[i])
				dbCounter = dbCounter.Where("find_in_set(?, assets.tags)", tagArr[i])
			}
		}
	}

	if active != "" {
		_active, err := strconv.ParseBool(active)
		if err == nil {
			db = db.Where("assets.active = ?", _active)
			dbCounter = dbCounter.Where("assets.active = ?", _active)
		}
	}

	// assetIds 非 nil 时只查这些资产（按节点筛选）；空列表表示没有资产
	if assetIds != nil {
		if len(assetIds) == 0 {
			return make([]model.AssetForPage, 0), 0, nil
		}
		db = db.Where("assets.id in ?", assetIds)
		dbCounter = dbCounter.Where("assets.id in ?", assetIds)
	}

	err = dbCounter.Count(&total).Error
	if err != nil {
		return nil, 0, err
	}

	if order == "ascend" {
		order = "asc"
	} else {
		order = "desc"
	}

	switch field {
	case "name":
	case "protocol":
	case "ip":
	case "active":
	case "lastAccessTime":
		field = "last_access_time"
	default:
		field = "created"
	}

	err = db.Order("assets." + field + " " + order).Offset((pageIndex - 1) * pageSize).Limit(pageSize).Find(&o).Error

	if o == nil {
		o = make([]model.AssetForPage, 0)
	}
	return
}

func (r assetRepository) Create(c context.Context, o *model.Asset) (err error) {
	return r.GetDB(c).Create(o).Error
}

// FindById 按 ID 查找，ID 必须完全一致：MySQL 的比较不区分大小写，直接授权却按原文的摘要查找，
// 换一种大小写就会漏掉它，只剩节点上可能更宽的授权
func (r assetRepository) FindById(c context.Context, id string) (o model.Asset, err error) {
	err = r.GetDB(c).Where("id = ?", id).First(&o).Error
	if err == nil && o.ID != id {
		return model.Asset{}, gorm.ErrRecordNotFound
	}
	return
}

func (r assetRepository) UpdateById(c context.Context, o *model.Asset, id string) error {
	o.ID = id
	return r.GetDB(c).Updates(o).Error
}

func (r assetRepository) UpdateActiveById(c context.Context, active bool, message, id string) error {
	return r.GetDB(c).Model(&model.Asset{}).Where("id = ?", id).Updates(map[string]interface{}{"active": active, "active_message": message}).Error
}

func (r assetRepository) DeleteById(c context.Context, assetId string) (err error) {
	return r.GetDB(c).Where("id = ?", assetId).Delete(&model.Asset{}).Error
}

func (r assetRepository) DeleteAttrByAssetId(c context.Context, assetId string) error {
	return r.GetDB(c).Where("asset_id = ?", assetId).Delete(&model.AssetAttribute{}).Error
}

func (r assetRepository) Count(c context.Context) (total int64, err error) {
	err = r.GetDB(c).Find(&model.Asset{}).Count(&total).Error
	return
}

func (r assetRepository) CountByActive(c context.Context, active bool) (total int64, err error) {
	err = r.GetDB(c).Find(&model.Asset{}).Where("active = ?", active).Count(&total).Error
	return
}

func (r assetRepository) CountByProtocol(c context.Context, protocol string) (total int64, err error) {
	err = r.GetDB(c).Find(&model.Asset{}).Where("protocol = ?", protocol).Count(&total).Error
	return
}

func (r assetRepository) FindTags(c context.Context) (o []string, err error) {
	var assets []model.Asset
	err = r.GetDB(c).Not("tags = '' or tags = '-' ").Find(&assets).Error
	if err != nil {
		return nil, err
	}

	o = make([]string, 0)

	for i := range assets {
		if len(assets[i].Tags) == 0 {
			continue
		}
		split := strings.Split(assets[i].Tags, ",")

		o = append(o, split...)
	}

	return utils.Distinct(o), nil
}

func (r assetRepository) UpdateAttributes(c context.Context, assetId, protocol string, m maps.Map) error {
	var data []model.AssetAttribute
	var parameterNames []string
	switch protocol {
	case "ssh":
		parameterNames = nt.SSHParameterNames
	case "rdp":
		parameterNames = nt.RDPParameterNames
	case "vnc":
		parameterNames = nt.VNCParameterNames
	case "telnet":
		parameterNames = nt.TelnetParameterNames
	case "kubernetes":
		parameterNames = nt.KubernetesParameterNames
	case nt.MySQL, nt.PostgreSQL, nt.Redis:
		parameterNames = nt.DatabaseParameterNames
	}

	for i := range parameterNames {
		name := parameterNames[i]
		if m[name] != nil && m[name] != "" {
			attr := genAttribute(assetId, name, m)
			value, err := EncryptAttributeValue(name, attr.Value, config.GlobalCfg.EncryptionPassword)
			if err != nil {
				return err
			}
			attr.Value = value
			data = append(data, attr)
		}
	}

	err := r.GetDB(c).Where("asset_id = ?", assetId).Delete(&model.AssetAttribute{}).Error
	if err != nil {
		return err
	}
	return r.GetDB(c).CreateInBatches(&data, len(data)).Error
}

func genAttribute(assetId, name string, m maps.Map) model.AssetAttribute {
	value := fmt.Sprintf("%v", m[name])
	attribute := model.AssetAttribute{
		Id:      utils.Sign([]string{assetId, name}),
		AssetId: assetId,
		Name:    name,
		Value:   value,
	}
	return attribute
}

func (r assetRepository) FindAttrById(c context.Context, assetId string) (o []model.AssetAttribute, err error) {
	err = r.GetDB(c).Where("asset_id = ?", assetId).Find(&o).Error
	if o == nil {
		o = make([]model.AssetAttribute, 0)
	}
	return o, err
}

func (r assetRepository) FindAssetAttrMapByAssetId(c context.Context, assetId string) (map[string]string, error) {
	asset, err := r.FindById(c, assetId)
	if err != nil {
		return nil, err
	}
	attributes, err := r.FindAttrById(c, assetId)
	if err != nil {
		return nil, err
	}

	var parameterNames []string
	switch asset.Protocol {
	case "ssh":
		parameterNames = nt.SSHParameterNames
	case "rdp":
		parameterNames = nt.RDPParameterNames
	case "vnc":
		parameterNames = nt.VNCParameterNames
	case "telnet":
		parameterNames = nt.TelnetParameterNames
	case "kubernetes":
		parameterNames = nt.KubernetesParameterNames
	}
	propertiesMap := PropertyRepository.FindAllMap(c)
	var attributeMap = make(map[string]string)
	for name := range propertiesMap {
		if utils.Contains(parameterNames, name) {
			attributeMap[name] = propertiesMap[name]
		}
	}

	for i := range attributes {
		value := attributes[i].Value
		if IsSecretAttribute(attributes[i].Name) && strings.HasPrefix(value, "v2:") {
			plain, err := utils.DecryptString(value, config.GlobalCfg.EncryptionPassword)
			if err != nil {
				return nil, fmt.Errorf("解密资产属性 %s 失败: %w", attributes[i].Name, err)
			}
			value = plain
		}
		attributeMap[attributes[i].Name] = value
	}
	return attributeMap, nil
}

// IsSecretAttribute 资产属性中的密钥类字段（SOCKS 代理密码、Kubernetes 客户端私钥等），与资产密码一样加密存储
func IsSecretAttribute(name string) bool {
	return utils.Contains(nt.SecretAttributeNames, name)
}

// EncryptAttributeValue 密钥类属性用 v2 格式加密；空值或占位符 "-" 原样返回。
// 接口写入的值总是加密，即使以 "v2:" 开头：否则用户可以把别处的密文填进 SOCKS 代理密码，
// 让系统在连接时替他解密（解密预言机）。只有启动迁移跳过已加密的值（EncryptPlaintextAttributes）
func EncryptAttributeValue(name, value string, key []byte) (string, error) {
	if !IsSecretAttribute(name) || value == "" || value == "-" {
		return value, nil
	}
	return utils.EncryptString(value, key)
}

// FindSecretAttributes 读取所有密钥类属性的原始存储值（不解密），供启动迁移和密钥轮换使用
func (r assetRepository) FindSecretAttributes(c context.Context) (o []model.AssetAttribute, err error) {
	err = r.GetDB(c).Where("name in ?", nt.SecretAttributeNames).Find(&o).Error
	return
}

// UpdateAttributeValue 按主键之外的组合（资产 + 名称）更新属性的存储值
func (r assetRepository) UpdateAttributeValue(c context.Context, assetId, name, value string) error {
	return r.GetDB(c).Model(&model.AssetAttribute{}).Where("asset_id = ? and name = ?", assetId, name).Update("value", value).Error
}

func (r assetRepository) UpdateAttrs(c context.Context, name, value, newValue string) error {
	sql := "update asset_attributes set value = ? where name = ? and value = ?"
	return r.GetDB(c).Exec(sql, newValue, name, value).Error
}

func (r assetRepository) ExistById(c context.Context, id string) (bool, error) {
	m := model.Asset{}
	var count uint64
	err := r.GetDB(c).Table(m.TableName()).Select("count(*)").
		Where("id = ?", id).
		Find(&count).
		Error
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (r assetRepository) FindMyAssets(c context.Context, pageIndex, pageSize int, name, protocol, tags string, assetIds []string, order, field string) (o []model.AssetForPage, total int64, err error) {
	db := r.GetDB(c).Table("assets").Select("assets.id,assets.name,assets.protocol,assets.active,assets.active_message,assets.tags,assets.description,assets.last_access_time").
		Where("id in ?", assetIds)
	dbCounter := r.GetDB(c).Table("assets").Where("id in ?", assetIds)

	if len(name) > 0 {
		db = db.Where("assets.name like ?", "%"+name+"%")
		dbCounter = dbCounter.Where("assets.name like ?", "%"+name+"%")
	}

	if len(protocol) > 0 {
		db = db.Where("assets.protocol = ?", protocol)
		dbCounter = dbCounter.Where("assets.protocol = ?", protocol)
	}

	if len(tags) > 0 {
		tagArr := strings.Split(tags, ",")
		for i := range tagArr {
			if config.GlobalCfg.DB == "sqlite" {
				db = db.Where("(',' || assets.tags || ',') LIKE ?", "%,"+tagArr[i]+",%")
				dbCounter = dbCounter.Where("(',' || assets.tags || ',') LIKE ?", "%,"+tagArr[i]+",%")
			} else {
				db = db.Where("find_in_set(?, assets.tags)", tagArr[i])
				dbCounter = dbCounter.Where("find_in_set(?, assets.tags)", tagArr[i])
			}
		}
	}

	err = dbCounter.Count(&total).Error
	if err != nil {
		return nil, 0, err
	}

	if order == "ascend" {
		order = "asc"
	} else {
		order = "desc"
	}

	switch field {
	case "name":
	case "protocol":
	case "ip":
	case "active":
	case "lastAccessTime":
		field = "last_access_time"
	default:
		field = "created"
	}

	err = db.Order("assets." + field + " " + order).Offset((pageIndex - 1) * pageSize).Limit(pageSize).Find(&o).Error

	if o == nil {
		o = make([]model.AssetForPage, 0)
	}
	return
}

func (r assetRepository) FindMyAssetTags(c context.Context, assetIds []string) (o []string, err error) {

	var assets []model.Asset
	err = r.GetDB(c).Not("tags = '' or tags = '-' ").Where("id in ?", assetIds).Find(&assets).Error
	if err != nil {
		return nil, err
	}

	o = make([]string, 0)

	for i := range assets {
		if len(assets[i].Tags) == 0 {
			continue
		}
		split := strings.Split(assets[i].Tags, ",")

		o = append(o, split...)
	}

	return utils.Distinct(o), nil
}

func (r assetRepository) UpdateLastAccessTime(ctx context.Context, assetId string, now common.JsonTime) error {
	asset := &model.Asset{ID: assetId, LastAccessTime: now}
	return r.GetDB(ctx).Table("assets").Updates(asset).Error
}

// SetAttributeIfEmpty 资产还没有该属性（或为空占位 "-"）时设置，返回最终的值以及是否由本次设置。
// 用于非密钥类属性（如首次连接记录的证书指纹）：主键由资产与属性名决定，并发插入时只有一次成功
func (r assetRepository) SetAttributeIfEmpty(c context.Context, assetId, name, value string) (string, bool, error) {
	if IsSecretAttribute(name) {
		return "", false, fmt.Errorf("secret attribute %s", name)
	}
	db := r.GetDB(c)
	res := db.Model(&model.AssetAttribute{}).Where("asset_id = ? and name = ? and (value = '' or value = '-')", assetId, name).Update("value", value)
	if res.Error != nil {
		return "", false, res.Error
	}
	if res.RowsAffected > 0 {
		return value, true, nil
	}
	err := db.Create(&model.AssetAttribute{Id: utils.Sign([]string{assetId, name}), AssetId: assetId, Name: name, Value: value}).Error
	if err == nil {
		return value, true, nil
	}
	// 已存在（另一次连接先记录了）：使用已有的值
	var existing model.AssetAttribute
	if e := db.Where("asset_id = ? and name = ?", assetId, name).First(&existing).Error; e != nil {
		return "", false, err
	}
	return existing.Value, false, nil
}
