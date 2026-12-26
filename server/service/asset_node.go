// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"strings"

	"next-terminal/server/common"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

var AssetNodeService = new(assetNodeService)

type assetNodeService struct {
	baseService
}

// NodeView 节点树的一项：带完整路径与直属/全部资产数
type NodeView struct {
	ID         string `json:"id"`
	ParentId   string `json:"parentId"`
	Name       string `json:"name"`
	Sort       int    `json:"sort"`
	Path       string `json:"path"`       // 例如「研发 / 数据库」
	AssetCount int    `json:"assetCount"` // 本节点及子节点下的资产数（去重）
}

// nodeTree 一次性载入的节点关系
type nodeTree struct {
	nodes    map[string]model.AssetNode
	children map[string][]string
}

func (s assetNodeService) load(ctx context.Context) (*nodeTree, error) {
	items, err := repository.AssetNodeRepository.FindAll(ctx)
	if err != nil {
		return nil, err
	}
	t := &nodeTree{nodes: map[string]model.AssetNode{}, children: map[string][]string{}}
	for _, n := range items {
		t.nodes[n.ID] = n
		t.children[n.ParentId] = append(t.children[n.ParentId], n.ID)
	}
	return t, nil
}

// descendants 节点自身及全部子孙节点
func (t *nodeTree) descendants(ids ...string) []string {
	seen := map[string]bool{}
	var out []string
	stack := append([]string(nil), ids...)
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[id] {
			continue
		}
		if _, ok := t.nodes[id]; !ok {
			continue
		}
		seen[id] = true
		out = append(out, id)
		stack = append(stack, t.children[id]...)
	}
	return out
}

// ancestors 节点自身及全部祖先节点
func (t *nodeTree) ancestors(ids ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, id := range ids {
		for depth := 0; id != "" && !seen[id] && depth < 64; depth++ {
			n, ok := t.nodes[id]
			if !ok {
				break
			}
			seen[id] = true
			out = append(out, id)
			id = n.ParentId
		}
	}
	return out
}

func (t *nodeTree) path(id string) string {
	var parts []string
	for depth := 0; id != "" && depth < 64; depth++ {
		n, ok := t.nodes[id]
		if !ok {
			break
		}
		parts = append([]string{n.Name}, parts...)
		id = n.ParentId
	}
	return strings.Join(parts, " / ")
}

// Tree 全部节点（按树的先序排列），带路径和资产数
func (s assetNodeService) Tree(ctx context.Context) ([]NodeView, error) {
	t, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	refs, err := repository.AssetNodeRepository.FindAllRefs(ctx)
	if err != nil {
		return nil, err
	}
	assetsOf := map[string][]string{}
	for _, r := range refs {
		assetsOf[r.NodeId] = append(assetsOf[r.NodeId], r.AssetId)
	}
	out := make([]NodeView, 0, len(t.nodes))
	var walk func(parent string)
	walk = func(parent string) {
		for _, id := range t.children[parent] {
			n := t.nodes[id]
			set := map[string]bool{}
			for _, d := range t.descendants(id) {
				for _, a := range assetsOf[d] {
					set[a] = true
				}
			}
			out = append(out, NodeView{ID: n.ID, ParentId: n.ParentId, Name: n.Name, Sort: n.Sort, Path: t.path(id), AssetCount: len(set)})
			walk(id)
		}
	}
	walk("")
	return out, nil
}

func (s assetNodeService) checkName(t *nodeTree, parentId, name, selfId string) error {
	if name == "" {
		return errors.New("请填写节点名称")
	}
	if len([]rune(name)) > 100 {
		return errors.New("节点名称不能超过 100 个字符")
	}
	for _, id := range t.children[parentId] {
		if id != selfId && t.nodes[id].Name == name {
			return errors.New("同一级下已有同名节点")
		}
	}
	return nil
}

func (s assetNodeService) Create(ctx context.Context, parentId, name string) (*model.AssetNode, error) {
	t, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	if _, ok := t.nodes[parentId]; parentId != "" && !ok {
		return nil, errors.New("上级节点不存在")
	}
	name = strings.TrimSpace(name)
	if err := s.checkName(t, parentId, name, ""); err != nil {
		return nil, err
	}
	n := &model.AssetNode{ID: utils.UUID(), ParentId: parentId, Name: name, Created: common.NowJsonTime()}
	return n, repository.AssetNodeRepository.Create(ctx, n)
}

// Update 重命名或移动节点；不能移到自己或自己的子节点下
func (s assetNodeService) Update(ctx context.Context, id, parentId, name string) error {
	t, err := s.load(ctx)
	if err != nil {
		return err
	}
	n, ok := t.nodes[id]
	if !ok {
		return errors.New("节点不存在")
	}
	if parentId != "" {
		if _, ok := t.nodes[parentId]; !ok {
			return errors.New("上级节点不存在")
		}
		for _, d := range t.descendants(id) {
			if d == parentId {
				return errors.New("不能把节点移到它自己或它的子节点下")
			}
		}
	}
	name = strings.TrimSpace(name)
	if err := s.checkName(t, parentId, name, id); err != nil {
		return err
	}
	n.Name, n.ParentId = name, parentId
	return repository.AssetNodeRepository.Update(ctx, &n)
}

// Delete 删除节点及其子节点。资产本身保留（只移出节点），按这些节点的授权一并删除
func (s assetNodeService) Delete(ctx context.Context, id string) error {
	t, err := s.load(ctx)
	if err != nil {
		return err
	}
	ids := t.descendants(id)
	if len(ids) == 0 {
		return errors.New("节点不存在")
	}
	err = s.Transaction(ctx, func(ctx context.Context) error {
		if err := repository.AssetNodeRepository.DeleteRefsByNodeIds(ctx, ids); err != nil {
			return err
		}
		if err := repository.AuthorisedRepository.DeleteByNodeIds(ctx, ids); err != nil {
			return err
		}
		if err := repository.AccountTemplateRepository.DeleteTargetsByTargetIds(ctx, "node", ids); err != nil {
			return err
		}
		return repository.AssetNodeRepository.DeleteByIds(ctx, ids)
	})
	if err == nil {
		// 节点授权没了：已无权访问的在线会话随之断开
		go SessionService.EnforceSessionPolicies()
	}
	return err
}

// ValidNodeIds 过滤出存在的节点 ID
func (s assetNodeService) ValidNodeIds(ctx context.Context, ids []string) ([]string, error) {
	t, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, id := range ids {
		if _, ok := t.nodes[id]; ok {
			out = append(out, id)
		} else if id != "" {
			return nil, errors.New("所选节点不存在")
		}
	}
	return out, nil
}

// AssetIdsUnder 节点（含子节点）下的全部资产
func (s assetNodeService) AssetIdsUnder(ctx context.Context, nodeIds ...string) ([]string, error) {
	t, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	return repository.AssetNodeRepository.FindAssetIdsByNodeIds(ctx, t.descendants(nodeIds...))
}

// NodeIdsCovering 能覆盖该资产的节点：资产所属节点及其全部祖先（按这些节点的授权都包含该资产）
func (s assetNodeService) NodeIdsCovering(ctx context.Context, assetId string) ([]string, error) {
	direct, err := repository.AssetNodeRepository.FindNodeIdsByAssetId(ctx, assetId)
	if err != nil || len(direct) == 0 {
		return nil, err
	}
	t, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	return t.ancestors(direct...), nil
}
