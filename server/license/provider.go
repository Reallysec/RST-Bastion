// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package license

// Provider 授权实现。Current 会被高频并发调用，不能有 I/O
type Provider interface {
	// Start 启动时加载授权并开始后台同步
	Start() error
	// Current 当前生效的授权
	Current() Status
	// Fingerprint 授权绑定用的本机指纹；不需要绑定时返回空
	Fingerprint() (string, error)
}

// community 社区版：没有授权，也不联网
type community struct{}

func (community) Start() error { return nil }

func (community) Fingerprint() (string, error) { return "", nil }

func (community) Current() Status {
	return Status{Edition: EditionCommunity, State: StateUnlicensed, Features: []string{}, MaxAssets: Unlimited, MaxUsers: Unlimited, MaxNodes: 1}
}

var provider Provider = community{}

// SetProvider 接入授权实现，只能在 init 阶段调用一次
func SetProvider(p Provider) {
	if _, ok := provider.(community); !ok {
		panic("license: provider already set")
	}
	provider = p
}

// Init 启动时加载授权
func Init() error { return provider.Start() }

// Current 当前生效的授权
func Current() Status { return provider.Current() }

// Fingerprint 授权绑定用的本机指纹
func Fingerprint() (string, error) { return provider.Fingerprint() }
