# Bastion 部署手册（Docker）

本手册介绍官方 Docker 安装包的安装、在线更新、一键升级、手动升级和发布流程。一键升级只支持这种部署方式：使用官方安装包，数据库为 SQLite。

## 1. 环境要求

- Linux（amd64 或 arm64），需要 Docker 和 docker compose 插件，以及 systemd（升级助手依赖它）。
- `/etc/machine-id` 必须存在且非空，授权通过它绑定本机。如果没有，执行 `systemd-machine-id-setup` 生成。
- 网络（可选）：
  - 在线激活授权需要访问 `license.reallysec.com:443`。
  - 新版本提醒和在线升级需要访问 `updates.reallysec.com:443`。
  - 不需要访问 GitHub 或其他站点。内网隔离环境见第 4.1 节。

## 2. 安装

```bash
tar xzf bastion-<版本>-linux-amd64.tar.gz
sudo mv bastion-<版本>-linux-amd64 /opt/bastion   # 这个目录就是安装目录，数据都在 ./data
cd /opt/bastion && sudo ./install.sh
```

`install.sh` 依次完成以下工作：

1. 导入镜像。
2. 生成 `.env`（所有部署参数都在这个文件里）。
3. 以 root 运行时，安装升级助手（第 5 节）。
4. 执行 `docker compose up -d`。

初始管理员账号为 `admin`，密码写在 `data/initial-admin-password`（仅 root 可读）。用 `sudo cat data/initial-admin-password` 查看，登录后修改密码，该文件会自动删除。

安装目录结构：

| 路径 | 内容 |
|---|---|
| `.env`、`docker-compose.yml` | 部署参数（版本号、端口、在线更新地址等） |
| `data/` | 数据库 `sqlite/next-terminal.db`、加密口令文件 `.encryption-key`、录像、网盘、内置 SSH 主机密钥 |
| `updater/` | 与升级助手共享的目录：升级请求 `spool/`、进度 `status.json` |
| `backups/` | 一键升级前的数据库备份（保留最近 3 份） |

> `data/.encryption-key` 用来加密资产密码等数据，必须和数据库一起备份。丢失这个文件后，加密数据将无法恢复。

### HTTPS

新装时 `install.sh` 会在 `data/tls/` 生成自签证书，并在 `.env` 中设置 `BASTION_TLS_CERT`、`BASTION_TLS_KEY`，服务以 HTTPS 提供（浏览器会提示证书不受信任）。换成正式证书：用自己的证书和私钥覆盖 `data/tls/cert.pem`、`data/tls/key.pem`（私钥权限 600），再执行 `docker compose restart bastion`。

从旧版本升级的安装保持原来的设置。HTTP 下登录密码、令牌和 SSH/RDP 会话内容都是明文传输，建议启用：按上面的路径放好证书，在 `.env` 中加入这两项后执行 `docker compose up -d`：

```bash
BASTION_TLS_CERT=/usr/local/next-terminal/data/tls/cert.pem
BASTION_TLS_KEY=/usr/local/next-terminal/data/tls/key.pem
```

也可以在前面放反向代理（Nginx 等）终止 TLS。需要在 `.env` 中设置：

- `BASTION_TRUSTED_PROXIES`：反向代理连到 Bastion 时使用的地址，多个用空格分隔。只有来自这些地址的请求才会采信 `X-Forwarded-For`（客户端 IP，用于登录日志、访问控制、登录策略与失败锁定）和 `X-Forwarded-Proto`。**尽量填具体 IP**（如 `192.0.2.10`），不要填整个网段：网段内的任何主机都能伪造客户端 IP。
- 代理与 Bastion 在同一台主机时，把 `BASTION_PORT` 写成 `127.0.0.1:8088`，控制台端口只对本机开放，别人不能绕过代理直接访问。
- 代理必须设置 `X-Forwarded-Proto: https`（Nginx：`proxy_set_header X-Forwarded-Proto $scheme;`）和 `X-Forwarded-For`，否则 Cookie 不带 `Secure`、不发送 HSTS。
- 在“系统设置 → 登录认证 → 外部访问地址”填写浏览器访问的地址（如 `https://bastion.example.com`）。单点登录回调地址、通行密钥都以它为准，不再依赖请求头推断。

> **代理在宿主机上、Bastion 在容器里时**，Bastion 看到的对端地址通常不是 `127.0.0.1`，而是 Docker 网桥的网关（如 `172.18.0.1`，由 docker-proxy 转发）；代理经 IPv6 连接时 docker-proxy 同样会把地址换成网关。先不设可信代理访问一次，在登录日志里看到的 IP 就是要填的地址；网关地址随 compose 网络而定，重建网络后需要核对。

经 HTTPS 访问时（直接 TLS，或经上述可信代理）默认发送 `Strict-Transport-Security: max-age=31536000`；同一域名还要提供 HTTP 服务时，在 `.env` 中设 `BASTION_HSTS=false`（配置项 `server.hsts`）关闭。

请求来自不在可信代理列表中的 HTTPS 反向代理时，服务日志会记一条警告，管理员打开系统设置页时也会看到提示。

## 3. 备份

停服后复制 `data/` 目录和 `.env`。`data/` 里同时有数据库和解密用的 `.encryption-key`，备份包等同于全部资产密码的明文，**必须加密保存**：

```bash
cd /opt/bastion
docker compose stop bastion
# 交互输入加密口令；恢复时 gpg -d bastion-日期.tar.gz.gpg | tar xz
tar czf - data .env docker-compose.yml | gpg -c -o /backup/bastion-$(date +%F).tar.gz.gpg
chmod 600 /backup/bastion-*.gpg
docker compose start bastion
```

也可以在“系统设置 → 备份与恢复”导出备份（用口令加密，不包含录像）。

## 4. 在线更新

### 4.1 新版本提醒

服务启动 1 分钟后检查一次，之后每 24 小时检查一次：从发布站下载版本信息 `latest.json`（几 KB），签名随响应头一起返回（内网镜像等没有该响应头时再下载签名 `latest.json.sig`），用程序内置的**发布签名公钥**（Ed25519，和授权公钥不是同一把）校验，通过后才会采用。签名不对、文件损坏或无法连接时，界面上不会出现提醒，原有信息保持不变，只在“系统设置 → 升级”里显示检查失败的原因。

- 有新版本时，**超级管理员**会在顶栏看到“新版本 x.y.z”，点击后进入“系统设置 → 升级”。在那里可以查看当前版本之后每个版本的更新说明、发布时间和本架构离线安装包的下载链接，也可以点“检查更新”立即检查（30 秒内最多检查一次）。其他用户看不到任何提示。
- 程序**不会自动升级**。需要超级管理员在控制台点击升级（第 5 节），或者手动升级（第 6 节）。
- 检查地址由 `.env` 中的 `UPDATE_URL` 决定。没有设置时，企业版使用 `https://updates.reallysec.com/releases/rst-bastion/latest.json`；社区版默认关闭在线检查，不会访问官方发布站。社区版填写这个地址后，从控制台升级会换成官方发布的程序。访问外网时使用 `.env` 中的 `HTTPS_PROXY` / `NO_PROXY`，和在线授权相同。
- **内网隔离环境**：在 `.env` 中设置 `UPDATE_URL=`（留空），然后执行 `docker compose up -d`。之后服务不会发出任何在线检查请求，界面显示“在线更新检查已关闭”。这种情况下仍然可以上传离线升级包升级。
- 开发版本（版本号为 `dev`）不检查更新。

## 5. 控制台一键升级

升级由宿主机上的**升级助手**执行（`bastion-updater`，以 root 运行的 systemd 服务）。

- 服务容器不挂载 Docker socket，也不能在宿主机上执行命令。它只做两件事：把“升级到某个版本”的请求和上传的离线包写进 `updater/spool/`，再读取升级助手写在 `updater/status.json` 里的进度。
- 升级助手用自己内置的发布公钥**重新校验所有文件**，只升级、不降级，也不监听任何端口。

**安装**

- `install.sh` 以 root 运行时会自动安装升级助手。
- 其他情况下，以 root 执行 `./install.sh updater /opt/bastion`。
- 查看状态：`systemctl status bastion-updater`、`journalctl -u bastion-updater`。
- “系统设置 → 升级”会显示升级助手是否在运行。

**使用**

只有超级管理员能升级，并且必须在控制台登录后操作，授权令牌（API）不能发起升级。

- **在线升级**：发现新版本后，在“系统设置 → 升级”点击“升级到 x.y.z”。只下载本机没有的镜像：guacd 镜像不变时不会重复下载。
- **离线升级**：上传离线安装包 `bastion-<版本>-linux-<架构>.tar.gz` 及其签名文件 `.tar.gz.sig`（两者在发布站同一目录下，也可以向供应商索取）。服务先校验签名、架构和版本，通过后才能点击升级。

**升级步骤**（控制台实时显示）

1. 校验签名。在线升级时重新下载并校验 `latest.json`；离线升级时先把包复制到升级助手专用的目录（只有 root 能访问），再校验签名。
2. 下载镜像（在线升级）或从离线包中解出镜像，逐个校验 SHA-256 和签名。
3. 导入镜像，核对镜像内容与签名的版本信息一致，再从新镜像中取出新版本的 `docker-compose.yml` 和升级助手。
4. 备份数据库：先停止服务，再把 `data/sqlite/next-terminal.db`（连同 `-wal`、`-shm`，如果存在）复制到 `backups/upgrade-<旧版本>-to-<新版本>-<时间>/`。
5. 切换版本：修改 `.env` 中的 `BASTION_VERSION`；替换 `docker-compose.yml`，旧文件保留为 `docker-compose.yml.bak-<旧版本>`；然后执行 `docker compose up -d`。
6. 健康检查：新版本的 `/healthz` 连续 3 次返回正常，并且响应头 `X-Bastion-Version` 是新版本号。最长等待 5 分钟，其中包括数据库结构升级的时间。

**失败时的处理**

- 第 1–3 步失败：不做任何更改。
- 第 4 步失败：重新启动原版本。
- 第 5–6 步失败：**自动回滚**。恢复原来的 `.env` 和 `docker-compose.yml`，用第 4 步的备份恢复数据库，再启动原版本。

升级成功后，升级助手会把自己替换成新版本附带的升级助手，并自动重启。

**注意事项**

- 从第 4 步停服到第 6 步完成，服务中断时间通常不超过 1 分钟，进行中的会话会断开，建议在业务低峰时操作。登录令牌只保存在内存中，服务重启后所有用户（包括发起升级的管理员）都需要重新登录；重新登录后在“系统设置 → 升级”查看结果。
- “系统设置 → 升级 → 更新记录”显示最近三次更新的内容和结果，失败、回滚和手动升级也算一次。升级结果由服务启动后补记。检查更新、上传离线包和发起升级的记录在“操作明细”里，也会写入服务日志。
- 更新后，超级管理员第一次进入控制台会看到一次更新内容，点“知道了”后不再显示。
- **在线下载走代理**：编辑 `/etc/systemd/system/bastion-updater.service`，取消 `Environment=HTTPS_PROXY=...` 的注释并填写代理地址，再执行 `systemctl daemon-reload && systemctl restart bastion-updater`。
- **关闭一键升级**：执行 `systemctl disable --now bastion-updater`。

**手动恢复**

只有控制台显示“回滚失败”或“已中断”时才需要手动恢复：

```bash
cd /opt/bastion
docker compose stop bastion
# 恢复升级前的部署文件（文件存在时）
cp .upgrade/rollback/.env .env && cp .upgrade/rollback/docker-compose.yml docker-compose.yml
# 恢复数据库（选最新的那份备份）
rm -f data/sqlite/next-terminal.db data/sqlite/next-terminal.db-wal data/sqlite/next-terminal.db-shm
cp backups/upgrade-<...>/next-terminal.db* data/sqlite/
docker compose up -d
```

## 6. 手动升级

以下情况需要手动升级：没有安装升级助手、一键升级不可用，或者使用 MySQL。

```bash
tar xzf bastion-<新版本>-linux-amd64.tar.gz && cd bastion-<新版本>-linux-amd64
gunzip -c images.tar.gz | docker load
cd /opt/bastion
# 升级前先按第 3 节备份（MySQL 部署请自行备份数据库）
cp docker-compose.yml docker-compose.yml.bak && cp <新包目录>/docker-compose.yml .
sed -i 's/^BASTION_VERSION=.*/BASTION_VERSION=<新版本>/' .env
docker compose up -d
```

数据库结构在服务启动时自动升级，升级不影响授权。一定要在**原安装目录**执行这些命令。

## 7. 升级注意事项

### 审计记录保留（1.5.0）

- “录像保留时长”只清理录像文件。会话、命令和 SQL 记录由“会话和命令记录保留时长”控制，升级后取原设置和 360 天中较长的一个，原来是永久的不变。设得比录像保留时长短时，按录像保留时长执行。
- “禁止手动删除审计记录”升级后保持关闭，需要时在“系统设置 → 日志”开启。开启后，登录日志里的“删除”变成“强制下线”：结束登录，但保留日志。

### 日志外发（1.5.0）

- 在“系统设置 → 日志外发”配置。格式为 RFC 5424，正文是 JSON；TCP 和 TLS 使用长度前缀分帧（RFC 6587 的 octet counting，rsyslog 和 syslog-ng 默认支持）。
- TLS 会校验服务器证书。日志服务器使用自签名证书或内部 CA 时，把 CA 证书（PEM）填到设置里。
- Syslog 没有应答，不保证一条不丢：UDP 可能丢失，TCP 和 TLS 在断线的瞬间可能丢失或重复少量日志。每条日志带唯一的 `id`，可以用它去重。堡垒机本地的日志不受影响。
- 连不上日志服务器时最多保留 10 万条待发日志，超出后丢弃最早的，设置页会显示丢弃的数量。
- 单个字段超过 4000 字节时会截断，完整内容在堡垒机里查看。
- 命令和 SQL 会原样发出，可能包含密码，所以默认不勾选。

### 反向代理与 HTTPS 判断

- 新版本只在请求来自 `BASTION_TRUSTED_PROXIES` 中的地址时才采信 `X-Forwarded-For` / `X-Forwarded-Proto`。部署在 TLS 反向代理后面、但没有设置可信代理也没有填写外部访问地址的安装，升级后**通行密钥和企业微信 / 钉钉 / 飞书登录会失败**（来源与回调地址按 http 生成），登录日志里的客户端 IP 变成代理的地址。升级前按上面“HTTPS”一节设置 `BASTION_TRUSTED_PROXIES` 并填写外部访问地址。
- 经 HTTPS 访问时令牌 Cookie 改名为 `__Host-bastion_token`，旧名称不再接受。已登录的用户不受影响：下一次操作时自动换发新 Cookie。

### RDP 服务器证书校验

- 资产打开“校验服务器证书”后，安全协议按服务器协商结果使用 NLA 或 TLS（也可在资产里指定 NLA / TLS / NLA（扩展）），不再使用“任意”：旧的 RDP 安全层不执行证书校验，中间人可以借此绕过校验。**只支持旧 RDP 安全层的服务器在打开校验后会被拒绝连接**，需在服务器上启用 TLS 或 NLA，或关闭该资产的证书校验。
- “首次连接时记录指纹”信任第一次连接时收到的证书，前提是那时网络上没有中间人（与 SSH 主机密钥相同）。对安全要求高的资产，请在服务器上用 `openssl x509 -fingerprint -sha256` 等方式核对后直接填写指纹。证书更换后在资产里清空指纹，下次连接重新记录。
- 首次记录的指纹由 Bastion 连接目标取得，guacd 连接时自己解析主机名。两者解析到不同的服务器时，guacd 会因指纹不符拒绝连接，不会放行。
- 经 RDP 网关连接时 Bastion 连不到目标，不会自动记录指纹，需要手工填写。网关自己的证书是否也要列入指纹尚未实测；连接被拒时，可以试着把网关证书的指纹一起填上，多个指纹用逗号分隔。

### 不再需要授权的功能

接入网关、计划任务、文件在线编辑、多因素认证、LDAP、原生客户端、录像对象存储和数据库访问不再检查授权，资产数量也不再限制。之前因为没有授权或授权失效而停用、但设置仍然开着的功能，升级后会立即恢复，升级前请先检查：

- 已开启的 Shell 计划任务会按时间表重新执行；不需要的请先关闭。
- 强制多因素认证策略重新生效，被覆盖但没有验证方式的账号登录后要先完成设置。
- LDAP 登录与定时同步、RADIUS 账号登录、短信与 RADIUS 验证重新可用；定时同步会停用目录中已不存在的 LDAP 用户。
- 录像对象存储恢复上传。

### 工单审批、命令复核与通知（专业版）

- **邮件发送**：系统设置里只填了邮件账号、未填密码时，旧版本不发送任何邮件；新版本改为不做 SMTP 认证直接发送（适用于内网免认证的中继）。如果之前故意留空密码来关闭邮件，请清空邮件服务器地址。
- **通知 Webhook**：不跟随 HTTP 重定向（重定向会把带签名的请求体转发到别的地址），目标返回 3xx 时按发送失败处理，请直接填写最终地址。内网地址照常允许，便于对接内网的 IM 网关；Webhook 地址只有管理员能修改。日志和“发送测试通知”的返回里不会出现 Webhook 地址（机器人地址里带着访问令牌）。
- **登录审批**：命中“需要审批”登录策略的用户（超级管理员除外，未开通工单审批授权时不生效）：
  - 不能创建访问令牌，已有的访问令牌调用接口时返回 403；需要自动化调用时请为其单独建一个不受审批策略约束的账号。
  - 登录时勾选的“记住登录”不生效，令牌按普通登录的有效期过期；升级前签发的“记住登录”令牌在下次请求时改为普通有效期。
  - 同一用户从同一地址重复登录会复用仍在等待的审批（之前页面上的等待随即失效），每个用户 10 分钟内最多新建 5 个登录审批。
- **资产申请**：默认可以申请全部资产、有效期最长 30 天；可在“工单审批 → 审批规则 → 高级选项”里限定可申请的节点和最长有效期。审批人必须能审批工单里的每一项资产或节点才能通过（只覆盖部分资产时只能驳回）；没有人能覆盖全部资产时超级管理员也会收到审批。审批时按当前的审批规则判断，规则调整后对待审批的工单立即生效。
