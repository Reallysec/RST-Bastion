// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package term

import (
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/proxy"
)

func NewSshClient(hostKeyId, ip string, port int, username, password, privateKey, passphrase string) (*ssh.Client, error) {
	var authMethod ssh.AuthMethod
	if username == "-" || username == "" {
		username = "root"
	}
	if password == "-" {
		password = ""
	}
	if privateKey == "-" {
		privateKey = ""
	}
	if passphrase == "-" {
		passphrase = ""
	}

	var err error
	if privateKey != "" {
		var key ssh.Signer
		if len(passphrase) > 0 {
			key, err = ssh.ParsePrivateKeyWithPassphrase([]byte(privateKey), []byte(passphrase))
			if err != nil {
				return nil, err
			}
		} else {
			key, err = ssh.ParsePrivateKey([]byte(privateKey))
			if err != nil {
				return nil, err
			}
		}
		authMethod = ssh.PublicKeys(key)
	} else {
		authMethod = ssh.Password(password)
	}

	config := &ssh.ClientConfig{
		Timeout:           3 * time.Second,
		User:              username,
		Auth:              []ssh.AuthMethod{authMethod},
		HostKeyCallback:   hostKeyCallback(hostKeyId),
		HostKeyAlgorithms: hostKeyAlgorithms(hostKeyId),
	}

	addr := fmt.Sprintf("%s:%d", ip, port)
	client, err := ssh.Dial("tcp", addr, config)
	if err != nil {
		return nil, hostKeyDialError(hostKeyId, addr, err)
	}
	return client, nil
}

func NewSshClientUseSocks(hostKeyId, ip string, port int, username, password, privateKey, passphrase string, socksProxyHost, socksProxyPort, socksProxyUsername, socksProxyPassword string) (*ssh.Client, error) {
	var authMethod ssh.AuthMethod
	if username == "-" || username == "" {
		username = "root"
	}
	if password == "-" {
		password = ""
	}
	if privateKey == "-" {
		privateKey = ""
	}
	if passphrase == "-" {
		passphrase = ""
	}

	var err error
	if privateKey != "" {
		var key ssh.Signer
		if len(passphrase) > 0 {
			key, err = ssh.ParsePrivateKeyWithPassphrase([]byte(privateKey), []byte(passphrase))
			if err != nil {
				return nil, err
			}
		} else {
			key, err = ssh.ParsePrivateKey([]byte(privateKey))
			if err != nil {
				return nil, err
			}
		}
		authMethod = ssh.PublicKeys(key)
	} else {
		authMethod = ssh.Password(password)
	}

	config := &ssh.ClientConfig{
		Timeout:           3 * time.Second,
		User:              username,
		Auth:              []ssh.AuthMethod{authMethod},
		HostKeyCallback:   hostKeyCallback(hostKeyId),
		HostKeyAlgorithms: hostKeyAlgorithms(hostKeyId),
	}

	socksProxyAddr := fmt.Sprintf("%s:%s", socksProxyHost, socksProxyPort)

	socks5, err := proxy.SOCKS5("tcp", socksProxyAddr,
		&proxy.Auth{User: socksProxyUsername, Password: socksProxyPassword},
		&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		},
	)
	if err != nil {
		return nil, err
	}

	addr := fmt.Sprintf("%s:%d", ip, port)
	conn, err := socks5.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}

	clientConn, channels, requests, err := ssh.NewClientConn(conn, addr, config)
	if err != nil {
		_ = conn.Close()
		return nil, hostKeyDialError(hostKeyId, addr, err)
	}

	return ssh.NewClient(clientConn, channels, requests), nil
}

// HostKeyVerifier 由 service 包设置：按资产、网关的标识校验 SSH 主机密钥（首次连接时记录，之后必须一致）。
// 原实现一律 InsecureIgnoreHostKey，网络路径上的人可以冒充目标机拿到资产密码或用私钥登录。
var HostKeyVerifier func(id string) ssh.HostKeyCallback

func hostKeyCallback(id string) ssh.HostKeyCallback {
	if HostKeyVerifier == nil || id == "" {
		return ssh.InsecureIgnoreHostKey()
	}
	return HostKeyVerifier(id)
}

// HostKeyAlgorithmsFor 由 service 包设置：返回连接某个目标时可接受的主机密钥算法（偏好顺序）
var HostKeyAlgorithmsFor func(id string) []string

func hostKeyAlgorithms(id string) []string {
	if HostKeyAlgorithmsFor == nil || id == "" {
		return nil
	}
	return HostKeyAlgorithmsFor(id)
}

// HostKeyTypeMissing 由 service 包设置：已记录主机密钥、但目标不再提供这种密钥时调用（记录并告警），返回给用户的错误
var HostKeyTypeMissing func(id, address string, cause error) error

// hostKeyDialError 只协商已记录的密钥类型，目标不再提供时握手报 no common algorithm for host key，按密钥变化处理
func hostKeyDialError(id, addr string, err error) error {
	var negotiation *ssh.AlgorithmNegotiationError
	if HostKeyTypeMissing != nil && id != "" && errors.As(err, &negotiation) && negotiation.What == "host key" {
		return HostKeyTypeMissing(id, addr, err)
	}
	return err
}

// AssetHostKeyID 资产的主机密钥标识（经接入网关时连接地址是本地隧道端口，所以按资产而不是按地址记录）
func AssetHostKeyID(assetId string) string { return "asset:" + assetId }

// GatewayHostKeyID 接入网关的主机密钥标识
func GatewayHostKeyID(gatewayId string) string { return "gateway:" + gatewayId }
