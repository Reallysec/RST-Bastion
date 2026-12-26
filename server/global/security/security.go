// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package security

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
)

const (
	RuleAllow  = "allow"
	RuleReject = "reject"
)

type Security struct {
	ID       string
	Rule     string
	IP       string
	Priority int64 // 越小优先级越高
}

type Manager struct {
	mu         sync.RWMutex
	securities map[string]*Security
	values     []*Security
}

func NewManager() *Manager {
	return &Manager{securities: map[string]*Security{}}
}

func (m *Manager) Clear() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.securities = map[string]*Security{}
	m.values = nil
}

// loadData 需在持有写锁时调用。
func (m *Manager) loadData() {
	values := make([]*Security, 0, len(m.securities))
	for _, s := range m.securities {
		values = append(values, s)
	}
	sort.SliceStable(values, func(i, j int) bool {
		// 优先级数字越小代表优先级越高
		return values[i].Priority < values[j].Priority
	})
	m.values = values
}

func (m *Manager) Values() []*Security {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]*Security(nil), m.values...)
}

func (m *Manager) Add(s *Security) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.securities[s.ID] = s
	m.loadData()
}

func (m *Manager) Del(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.securities, id)
	m.loadData()
}

// Allowed 按优先级从高到低匹配，命中的第一条规则决定结果；没有命中任何规则时放行。
func (m *Manager) Allowed(ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		// 无法解析的地址：有规则时拒绝，无规则时放行
		return len(m.Values()) == 0
	}
	addr = addr.Unmap()
	for _, s := range m.Values() {
		if MatchIP(s.IP, addr) {
			return s.Rule != RuleReject
		}
	}
	return true
}

// MatchIP 判断地址是否命中规则。规则支持逗号分隔的多个条目，每个条目可以是
// 单个 IP、CIDR（10.0.0.0/8、fd00::/8）或范围（192.168.1.1-192.168.1.100）。
func MatchIP(rule string, addr netip.Addr) bool {
	for _, item := range strings.Split(rule, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		switch {
		case strings.Contains(item, "/"):
			prefix, err := netip.ParsePrefix(item)
			if err == nil && prefix.Contains(addr) {
				return true
			}
		case strings.Contains(item, "-"):
			parts := strings.SplitN(item, "-", 2)
			start, err1 := netip.ParseAddr(strings.TrimSpace(parts[0]))
			end, err2 := netip.ParseAddr(strings.TrimSpace(parts[1]))
			if err1 != nil || err2 != nil {
				continue
			}
			start, end = start.Unmap(), end.Unmap()
			if start.BitLen() == addr.BitLen() && addr.Compare(start) >= 0 && addr.Compare(end) <= 0 {
				return true
			}
		default:
			ip, err := netip.ParseAddr(item)
			if err == nil && ip.Unmap() == addr {
				return true
			}
		}
	}
	return false
}

var GlobalSecurityManager *Manager

func init() {
	GlobalSecurityManager = NewManager()
}

// Validate 检查规则格式。原实现不校验，写错的条目（如 /33、未知规则类型）静默不生效。
func Validate(rule, ip string) error {
	if rule != RuleAllow && rule != RuleReject {
		return fmt.Errorf("未知的规则类型：%s", rule)
	}
	n := 0
	for _, item := range strings.Split(ip, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		n++
		var err error
		switch {
		case strings.Contains(item, "/"):
			_, err = netip.ParsePrefix(item)
		case strings.Contains(item, "-"):
			parts := strings.SplitN(item, "-", 2)
			start, err1 := netip.ParseAddr(strings.TrimSpace(parts[0]))
			end, err2 := netip.ParseAddr(strings.TrimSpace(parts[1]))
			switch {
			case err1 != nil:
				err = err1
			case err2 != nil:
				err = err2
			case start.Unmap().BitLen() != end.Unmap().BitLen() || start.Unmap().Compare(end.Unmap()) > 0:
				err = errors.New("范围起止地址不匹配")
			}
		default:
			_, err = netip.ParseAddr(item)
		}
		if err != nil {
			return fmt.Errorf("IP 条目「%s」格式不正确", item)
		}
	}
	if n == 0 {
		return errors.New("IP 不能为空")
	}
	return nil
}
