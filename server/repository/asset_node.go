// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"

	"next-terminal/server/model"
	"next-terminal/server/utils"
)

var AssetNodeRepository = new(assetNodeRepository)

type assetNodeRepository struct {
	baseRepository
}

func (r assetNodeRepository) FindAll(c context.Context) (o []model.AssetNode, err error) {
	err = r.GetDB(c).Order("sort asc, name asc").Find(&o).Error
	if o == nil {
		o = make([]model.AssetNode, 0)
	}
	return
}

func (r assetNodeRepository) FindById(c context.Context, id string) (o model.AssetNode, err error) {
	err = r.GetDB(c).Where("id = ?", id).First(&o).Error
	return
}

func (r assetNodeRepository) Create(c context.Context, o *model.AssetNode) error {
	return r.GetDB(c).Create(o).Error
}

func (r assetNodeRepository) Update(c context.Context, o *model.AssetNode) error {
	return r.GetDB(c).Model(o).Select("name", "parent_id", "sort").Updates(o).Error
}

func (r assetNodeRepository) DeleteByIds(c context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	return r.GetDB(c).Where("id in ?", ids).Delete(&model.AssetNode{}).Error
}

func (r assetNodeRepository) FindAllRefs(c context.Context) (o []model.AssetNodeRef, err error) {
	err = r.GetDB(c).Find(&o).Error
	return
}

func (r assetNodeRepository) FindNodeIdsByAssetId(c context.Context, assetId string) (ids []string, err error) {
	err = r.GetDB(c).Model(&model.AssetNodeRef{}).Where("asset_id = ?", assetId).Pluck("node_id", &ids).Error
	if ids == nil {
		ids = make([]string, 0)
	}
	return
}

func (r assetNodeRepository) FindAssetIdsByNodeIds(c context.Context, nodeIds []string) (ids []string, err error) {
	if len(nodeIds) == 0 {
		return nil, nil
	}
	err = r.GetDB(c).Model(&model.AssetNodeRef{}).Where("node_id in ?", nodeIds).Distinct().Pluck("asset_id", &ids).Error
	return
}

// SetAssetNodes 用 nodeIds 替换资产所属的节点
func (r assetNodeRepository) SetAssetNodes(c context.Context, assetId string, nodeIds []string) error {
	if err := r.GetDB(c).Where("asset_id = ?", assetId).Delete(&model.AssetNodeRef{}).Error; err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, nodeId := range nodeIds {
		if nodeId == "" || seen[nodeId] {
			continue
		}
		seen[nodeId] = true
		if err := r.GetDB(c).Create(&model.AssetNodeRef{ID: utils.UUID(), AssetId: assetId, NodeId: nodeId}).Error; err != nil {
			return err
		}
	}
	return nil
}

func (r assetNodeRepository) CreateRef(c context.Context, o *model.AssetNodeRef) error {
	return r.GetDB(c).Create(o).Error
}

func (r assetNodeRepository) DeleteRefsByAssetId(c context.Context, assetId string) error {
	return r.GetDB(c).Where("asset_id = ?", assetId).Delete(&model.AssetNodeRef{}).Error
}

func (r assetNodeRepository) DeleteRefsByNodeIds(c context.Context, nodeIds []string) error {
	if len(nodeIds) == 0 {
		return nil
	}
	return r.GetDB(c).Where("node_id in ?", nodeIds).Delete(&model.AssetNodeRef{}).Error
}
