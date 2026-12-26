// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package gateway

import (
	"sync"

	"next-terminal/server/model"
)

// GlobalGatewayManager 全局的接入网关登记表
var GlobalGatewayManager = &manager{gateways: map[string]*Gateway{}}

type manager struct {
	mu       sync.RWMutex
	gateways map[string]*Gateway
}

// GetById 没有登记时返回 nil
func (m *manager) GetById(id string) *Gateway {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.gateways[id]
}

func newGateway(item *model.AccessGateway) *Gateway {
	return &Gateway{
		ID:          item.ID,
		GatewayType: item.GatewayType,
		IP:          item.IP,
		Port:        item.Port,
		Username:    item.Username,
		Password:    item.Password,
		PrivateKey:  item.PrivateKey,
		Passphrase:  item.Passphrase,
		Message:     messageIdle,
		tunnels:     map[string]*Tunnel{},
	}
}

// Add 登记网关，此时不连接：第一次打开隧道或探测时才连接。
// 同一 id 已登记时直接换成新的，再关闭旧的，查询不会遇到空档
func (m *manager) Add(item *model.AccessGateway) *Gateway {
	g := newGateway(item)
	m.mu.Lock()
	replaced := m.gateways[g.ID]
	m.gateways[g.ID] = g
	m.mu.Unlock()
	// 被替换的网关不再能通过登记表找到，不关闭的话之后删除网关时断不开它的隧道
	if replaced != nil {
		replaced.Close()
	}
	return g
}

// GetOrAdd 已登记时返回现有的网关，否则登记。并发调用得到同一个网关，不会关闭别人正在使用的
func (m *manager) GetOrAdd(item *model.AccessGateway) *Gateway {
	m.mu.Lock()
	defer m.mu.Unlock()
	if g := m.gateways[item.ID]; g != nil {
		return g
	}
	g := newGateway(item)
	m.gateways[g.ID] = g
	return g
}

// Del 关闭网关并移除登记
func (m *manager) Del(id string) {
	m.mu.Lock()
	g := m.gateways[id]
	delete(m.gateways, id)
	m.mu.Unlock()
	// 在锁外关闭：网关可能正在拨号，不能让其他网关的查询跟着等待
	if g != nil {
		g.Close()
	}
}
