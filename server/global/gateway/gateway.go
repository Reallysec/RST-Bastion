// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package gateway

import (
	"errors"
	"fmt"
	"net"
	"next-terminal/server/common/term"
	"next-terminal/server/config"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	gatewayTypeRDP = "rdp"
	messageIdle    = "暂未使用"
)

// Gateway 接入网关。SSH 网关的所有隧道与探测共用一条 SSH 连接，用完即断开
type Gateway struct {
	ID          string
	GatewayType string
	IP          string
	Port        int
	Username    string
	Password    string
	PrivateKey  string
	Passphrase  string
	Connected   bool
	Message     string
	SshClient   *ssh.Client

	// mutex 保护 SshClient、tunnels、probes，拨号期间一直持有
	mutex   sync.Mutex
	tunnels map[string]*Tunnel
	probes  int // 进行中的 Probe 数，不为 0 时不能断开网关

	// stateMu 只保护 Connected、Message。写入时同时持有 mutex；展示状态只取 stateMu，拨号期间不会卡住网关列表。
	// 加锁顺序固定为先 mutex 后 stateMu
	stateMu sync.Mutex
}

// IsRDGateway 是否为微软远程桌面网关，其余类型（含空）都是 SSH 网关
func (g *Gateway) IsRDGateway() bool {
	return g.GatewayType == gatewayTypeRDP
}

// OpenSshTunnel 打开一条到 ip:port 的隧道，返回供 guacd 等连接的主机名与端口
func (g *Gateway) OpenSshTunnel(id, ip string, port int) (exposedIP string, exposedPort int, err error) {
	// 要解析 guacd 的域名，可能较慢，放在锁外
	allowed := allowedTunnelClients()

	g.mutex.Lock()
	defer g.mutex.Unlock()
	// 先关闭同一 id 的旧隧道，否则它被覆盖后监听端口泄漏
	g.dropTunnel(id)
	if err := g.ensureConnected(); err != nil {
		return "", 0, err
	}
	t, exposedIP, exposedPort, err := openTunnel(g.SshClient, ip, port, allowed)
	if err != nil {
		// 刚建立的网关连接可能没有别的使用者
		g.releaseIfIdle()
		return "", 0, err
	}
	if g.tunnels == nil {
		g.tunnels = map[string]*Tunnel{}
	}
	g.tunnels[id] = t
	return exposedIP, exposedPort, nil
}

// CloseSshTunnel 关闭隧道，网关不再有使用者时断开；id 不存在时不报错
func (g *Gateway) CloseSshTunnel(id string) {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	g.dropTunnel(id)
	g.releaseIfIdle()
}

// Close 关闭全部隧道并断开网关；还有进行中的 Probe 时由最后一个 Probe 断开
func (g *Gateway) Close() {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	for id := range g.tunnels {
		g.dropTunnel(id)
	}
	g.releaseIfIdle()
}

// dropTunnel 调用方须持有 mutex
func (g *Gateway) dropTunnel(id string) {
	if t, ok := g.tunnels[id]; ok {
		t.Close()
		delete(g.tunnels, id)
	}
}

// releaseIfIdle 没有隧道和探测在用时断开网关，调用方须持有 mutex
func (g *Gateway) releaseIfIdle() {
	if len(g.tunnels) > 0 || g.probes > 0 {
		return
	}
	if g.SshClient != nil {
		_ = g.SshClient.Close()
		g.SshClient = nil
	}
	g.setStatus(false, messageIdle)
}

// ensureConnected 确保网关 SSH 连接可用，调用方须持有 mutex。
func (g *Gateway) ensureConnected() error {
	if g.Connected && !alive(g.SshClient) {
		// 网关重启或网络中断后原连接已失效：原实现一直复用它，直到所有隧道关闭才恢复
		_ = g.SshClient.Close()
		g.setStatus(false, g.Message)
	}
	if !g.Connected {
		sshClient, err := term.NewSshClient(term.GatewayHostKeyID(g.ID), g.IP, g.Port, g.Username, g.Password, g.PrivateKey, g.Passphrase)
		if err != nil {
			g.setStatus(false, "接入网关不可用："+err.Error())
			return errors.New(g.Message)
		}
		g.SshClient = sshClient
		g.setStatus(true, "使用中")
	}
	return nil
}

// Probe 经网关直接拨号目标地址检测其是否可达。原实现对本地隧道端口做 TCP 探测，
// 本地监听总能握手成功，经网关的资产永远显示在线。
func (g *Gateway) Probe(ip string, port int, timeout time.Duration) error {
	g.mutex.Lock()
	if err := g.ensureConnected(); err != nil {
		g.mutex.Unlock()
		return err
	}
	client := g.SshClient
	g.probes++
	g.mutex.Unlock()

	done := make(chan error, 1)
	go func() {
		conn, err := client.Dial("tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
		if err == nil {
			_ = conn.Close()
		}
		done <- err
	}()
	var err error
	select {
	case err = <-done:
	case <-time.After(timeout):
		err = fmt.Errorf("经接入网关连接 %s:%d 超时", ip, port)
	}

	// 没有隧道和其他探测在用时与 CloseSshTunnel 一致，释放网关连接
	g.mutex.Lock()
	g.probes--
	if len(g.tunnels) == 0 && g.probes == 0 && g.SshClient == client {
		_ = client.Close()
		g.setStatus(false, "暂未使用")
	}
	g.mutex.Unlock()
	return err
}

// allowedTunnelClients 返回允许连接隧道端口的地址：本机网卡地址与 guacd 解析出的地址。
func allowedTunnelClients() map[string]struct{} {
	allowed := map[string]struct{}{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				allowed[ipNet.IP.String()] = struct{}{}
			}
		}
	}
	if config.GlobalCfg != nil && config.GlobalCfg.Guacd != nil {
		if ips, err := net.LookupIP(config.GlobalCfg.Guacd.Hostname); err == nil {
			for _, ip := range ips {
				allowed[ip.String()] = struct{}{}
			}
		}
	}
	return allowed
}

// Status 加锁读取连接状态（供接口展示，避免与建立隧道并发读写）。
func (g *Gateway) setStatus(connected bool, message string) {
	g.stateMu.Lock()
	defer g.stateMu.Unlock()
	g.Connected, g.Message = connected, message
}

func (g *Gateway) Status() (connected bool, message string) {
	g.stateMu.Lock()
	defer g.stateMu.Unlock()
	return g.Connected, g.Message
}

// alive 发送一次 keepalive 请求检测 SSH 连接是否仍然可用，5 秒无响应视为失效。
// 服务端不认识该请求时回复失败，但 err 为 nil，同样说明连接正常。
func alive(c *ssh.Client) bool {
	if c == nil {
		return false
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
		done <- err
	}()
	select {
	case err := <-done:
		return err == nil
	case <-time.After(5 * time.Second):
		return false
	}
}
