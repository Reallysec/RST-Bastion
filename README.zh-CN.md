# RST Bastion

[English](README.md) · [版本对比](EDITIONS.zh-CN.md) · [参与贡献](CONTRIBUTING.md#参与贡献) · [安全策略](SECURITY.md)

RST Bastion 是部署在自己网络里的 Web 堡垒机。团队成员用浏览器或自己习惯的客户端连接服务器、
桌面和数据库，全程看不到真实密码，每次会话都有录像。

## 功能

- **接入**：浏览器中使用 SSH、RDP、VNC、Telnet、Kubernetes；MySQL、PostgreSQL、Redis 有网页客户端。
  本机的 SSH、SFTP 和数据库客户端用短期令牌连接。
- **控制**：按用户、用户组、资产和账号授权；控制上传、下载和剪贴板；拦截或告警高危命令和 SQL；按地址和
  时间限制登录。
- **审计**：会话录像、实时监控、强制断开；命令、SQL、文件、登录和操作日志。录像可存到兼容 S3 的对象存储，
  日志可外发到日志服务器。
- **登录安全**：身份验证器、通行密钥、短信、RADIUS 多因素认证，可强制开启；密码策略；LDAP / AD。
- **运维**：计划任务、批量命令、接入隔离网络的网关、加密备份与恢复。

本仓库是社区版，不限用户数和资产数，不需要注册。专业版和企业版增加单点登录、审批、命令复核、自动改密、
多组织等功能，见[版本对比](EDITIONS.zh-CN.md)。

控制台支持中文和英文。

## 安装

目标主机需要 Linux（amd64 或 arm64）、Docker、compose 插件和 systemd。先从源码构建安装包（需要
Go 1.26、Docker 28 或更新版本（含 buildx）和 bash）：

```bash
git clone https://github.com/Reallysec/RST-Bastion.git && cd RST-Bastion
deploy/package.sh 1.5.0 amd64      # 生成 dist/bastion-1.5.0-linux-amd64.tar.gz
```

再到目标主机上安装：

```bash
tar xzf bastion-1.5.0-linux-amd64.tar.gz
sudo mv bastion-1.5.0-linux-amd64 /opt/bastion
cd /opt/bastion && sudo ./install.sh
sudo cat data/initial-admin-password
```

浏览器打开 `https://<主机>:8088`，用 `admin` 登录。默认是自签证书，浏览器会提示不受信任，可换成自己的证书。
HTTPS、反向代理、备份和升级见[部署手册](docs/DEPLOY.md)。

## 对外连接

社区版不会主动访问外网：没有遥测，不校验授权，在线更新检查默认关闭（设置 `UPDATE_URL` 后才开启），只连接你
配置的资产和服务。

## 许可证

版权所有 (c) 2026 至今 安徽斯普朗克信息技术有限公司

本仓库的代码以 [AGPL-3.0-only](LICENSE) 授权，第三方组件适用各自的许可证
（[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)）。修改后通过网络提供给他人使用的，必须向使用者提供你的
源码：用户菜单里的源码链接就是为此准备的，地址在 `server/branding/branding.go` 的 `SourceURL` 中设置。
付费版本适用[商业许可](LICENSE-COMMERCIAL.md)。

RST Bastion 派生自 dushixiang 的 [Next Terminal](https://github.com/next-terminal/next-terminal) 1.x
（以 Apache-2.0 发布的版本），并做了大量修改，与该项目没有关联，也未获其背书，见 [NOTICE](NOTICE)。
