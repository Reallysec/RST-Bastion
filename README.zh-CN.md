<p align="center">
  <img src=".github/assets/logo.png" width="96" height="96" alt="RST Bastion">
</p>

<h1 align="center">RST Bastion</h1>

<p align="center">
  <b>把服务器交给团队用，不用交出密码。</b><br>
  部署在自己网络里的堡垒机，支持 SSH、RDP、VNC、Telnet、Kubernetes 和数据库：<br>
  用浏览器或自己的客户端连接，管住每条命令，录下每次会话。开源，不限用户数和资产数。
</p>

<p align="center">
  <a href="https://github.com/Reallysec/RST-Bastion/releases"><img src="https://img.shields.io/github/v/release/Reallysec/RST-Bastion?label=release&color=475569" alt="最新版本"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-1BA9F5" alt="许可证：AGPL-3.0"></a>
  <img src="https://img.shields.io/badge/arch-amd64_%7C_arm64-334155" alt="amd64 和 arm64">
  <img src="https://img.shields.io/badge/deploy-Docker-2496ED?logo=docker&logoColor=white" alt="Docker 部署">
  <a href="https://reallysec.com/docs/rst-bastion"><img src="https://img.shields.io/badge/docs-reallysec.com-343741" alt="文档"></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <b>简体中文</b> · <a href="https://reallysec.com/docs/rst-bastion">文档</a> · <a href="EDITIONS.zh-CN.md">版本对比</a> · <a href="https://github.com/Reallysec/RST-Bastion/releases">版本发布</a> · <a href="https://github.com/Reallysec/RST-Bastion/issues">报告问题</a>
</p>

<p align="center">
  <img src=".github/assets/command-logs.zh.png" alt="命令日志：谁在哪台服务器上执行了什么，包括一条被拦截的命令和一条告警" width="92%">
</p>

## 为什么选 RST Bastion

- **没有人需要知道真实密码。** 资产账号加密保存在堡垒机上，由堡垒机代为登录；本机客户端用短期令牌连接。
- **会话中也能管，不只是管登录。** 拦截或告警高危命令和 SQL，控制上传、下载和剪贴板，实时查看会话并随时断开。
- **每次会话都有记录。** 录像、命令、SQL、文件传输、登录和管理操作，都在一处查看。
- **数据留在你的网络里。** 社区版不会主动访问外网：没有遥测，不用注册，不校验授权。

## 快速开始

目标主机需要 Linux（amd64 或 arm64）、Docker、compose 插件和 systemd（[完整系统要求](https://reallysec.com/docs/rst-bastion/install/requirements)）。

社区版从本仓库的源码构建。构建机需要 Go 1.26、Docker 28 或更新版本（含 buildx）和 bash：

```bash
git clone https://github.com/Reallysec/RST-Bastion.git && cd RST-Bastion
deploy/package.sh 1.5.2 amd64      # 或 arm64；生成 dist/bastion-1.5.2-linux-amd64.tar.gz
```

把安装包复制到目标主机上安装：

```bash
tar xzf bastion-1.5.2-linux-amd64.tar.gz
sudo mv bastion-1.5.2-linux-amd64 /opt/bastion
cd /opt/bastion && sudo ./install.sh
sudo cat data/initial-admin-password
```

`install.sh` 导入镜像，生成 `.env` 和自签证书，然后启动容器。镜像都在安装包里，目标主机不需要联网。

浏览器打开 `https://<主机>:8088`，用 `admin` 和上面的密码登录，按提示修改密码。换成自己的证书之前，浏览器会提示证书不受信任。

HTTPS、反向代理、备份、升级和全部 `.env` 项：[安装文档](https://reallysec.com/docs/rst-bastion/install/deploy)、[部署手册](docs/DEPLOY.md)。

## 功能

以下能力全部开源，不限用户数和资产数。

- **网页接入**：浏览器中使用 SSH、RDP、VNC、Telnet、Kubernetes，可以上传、下载和在线编辑文件。
- **数据库**：MySQL、PostgreSQL、Redis 网页客户端；`mysql`、`psql`、`redis-cli`、DBeaver 等本机客户端经代理连接。
- **本机 SSH 和 SFTP**：用自己的终端或 SFTP 客户端，凭短期令牌或公钥连接。
- **接入网关**：通过 SSH 隧道或 RD Gateway 访问隔离网络。
- **授权**：用户、用户组和自定义角色；按用户、用户组、资产和账号授权；上传、下载、复制、粘贴分别控制。
- **命令和 SQL 过滤**：按命令或正则拦截、告警。
- **登录安全**：密码策略、LDAP / AD、RADIUS；身份验证器、通行密钥、短信；按角色或用户组强制多因素认证；按来源地址和时间限制登录。
- **会话审计**：录像与回放、实时监控、强制断开。
- **日志**：命令、SQL、文件传输、登录、操作日志，可外发到 syslog 服务器。
- **留存**：录像可存到兼容 S3 的对象存储；可禁止手动删除审计记录。
- **运维**：计划任务、批量命令；站内、邮件和 Webhook 通知。
- **备份**：加密导出与恢复。
- **语言**：控制台支持中文和英文。

<table>
  <tr>
    <td><img src=".github/assets/live-sessions.zh.png" alt="在线会话：监控或断开"></td>
    <td><img src=".github/assets/terminal.zh.png" alt="浏览器里的 SSH 终端"></td>
  </tr>
</table>

<table>
  <tr>
    <td><img src=".github/assets/database.zh.png" alt="MySQL 网页客户端"></td>
    <td><img src=".github/assets/desktop.zh.png" alt="浏览器里的远程桌面"></td>
  </tr>
</table>

## 付费版本

适合需要审批、接入公司统一登录，或服务多个组织的团队：

| | 社区版 | 专业版 | 企业版 |
|---|:---:|:---:|:---:|
| [功能](#功能)一节的全部能力 | ✅ | ✅ | ✅ |
| **单点登录**：OIDC、企业微信、钉钉、飞书 | — | ✅ | ✅ |
| **审批**：登录审批、资产申请工单、命令和 SQL 复核 | — | ✅ | ✅ |
| **账号自动化**：自动改密、账号推送、账号发现 | — | ✅ | ✅ |
| **会话共享**、**文件分发与剧本**、**合规报表** | — | ✅ | ✅ |
| **多组织**：资产、授权和审计数据互相隔离 | — | — | ✅ |
| 控制台**一键升级**，失败自动回滚 | — | ✅ | ✅ |
| 授权 | AGPL-3.0 | 商业许可 | 商业许可 |

付费版本是单独的构建，提供现成的安装包。数据库结构与社区版相同，从社区版换过来数据不变。[申请 14 天试用](https://reallysec.com/trial?product=rst-bastion) · [版本对比](EDITIONS.zh-CN.md)

**我们的承诺：** 已经开源的功能不会移到付费版本，社区版也不会限制用户数或资产数。[全文](EDITIONS.zh-CN.md#我们的承诺)

## 架构与数据边界

<p align="center">
  <img src=".github/assets/arch.zh.svg" alt="架构：客户端连接堡垒机，堡垒机用托管的账号连接资产" width="72%">
</p>

- **入站**：控制台 8088，本机 SSH 和 SFTP 客户端 8089，启用数据库代理时再加对应端口。
- **出站**：只连接你配置的资产和服务。在线更新检查默认关闭，设置 `UPDATE_URL` 后才开启。
- **存储**：数据都在主机的 `data/` 目录。资产密码用 `data/.encryption-key` 加密，请和数据库一起备份，丢失后加密数据无法恢复。

## 支持的环境

| 组件 | 支持 |
|---|---|
| 主机 | Linux（amd64 或 arm64），带 Docker、compose 插件和 systemd |
| 资产协议 | SSH、RDP、VNC、Telnet、Kubernetes、MySQL、PostgreSQL、Redis |
| 目录与登录 | 本地账号、LDAP / AD、RADIUS |
| 录像存储 | 本地磁盘或兼容 S3 的对象存储 |

## 支持

- **新版本和安全修复**：在本仓库选择 Watch › Custom，勾选 Releases 和 Security alerts。
- **提问和报告问题**：提交 [issue](https://github.com/Reallysec/RST-Bastion/issues)。
- **安全漏洞**：不要公开提 issue，按[安全策略](SECURITY.md)私下报告。
- **参与贡献**：见[贡献指南](CONTRIBUTING.md#参与贡献)。

## 许可证

本仓库的代码以 [GNU AGPL-3.0](LICENSE)（AGPL-3.0-only）授权，第三方组件适用各自的许可证，见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。修改后通过网络提供给他人使用的，必须向使用者提供你的源码：用户菜单里的源码链接就是为此准备的，地址在 `server/branding/branding.go` 的 `SourceURL` 中设置。付费版本适用[商业许可](LICENSE-COMMERCIAL.md)。「RST」「Reallysec」「斯普朗克」和产品标识是[商标](TRADEMARKS.md)。

RST Bastion 派生自 dushixiang 的 [Next Terminal](https://github.com/next-terminal/next-terminal) 1.x（以 Apache-2.0 发布的版本），并做了大量修改，与该项目没有关联，也未获其背书，见 [NOTICE](NOTICE)。

版权所有 (c) 2026 至今 安徽斯普朗克信息技术有限公司
