#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

# Bastion 离线安装脚本：在解压后的安装包目录里执行。
#   sudo ./install.sh                全新安装到本目录（本目录即安装目录，数据在 ./data）
#   sudo ./install.sh updater [DIR]  只安装或更新控制台一键升级所需的升级助手，DIR 为安装目录（默认本目录）
set -euo pipefail
cd "$(dirname "$0")"
PKG_DIR=$(pwd)

# install_updater DIR：为安装在 DIR 的 Bastion 安装升级助手（root 运行的 systemd 服务，不监听端口）
install_updater() {
  local dir=$1
  if [ "$(id -u)" -ne 0 ]; then
    echo "提示：控制台一键升级需要升级助手，请以 root 执行：sudo $PKG_DIR/install.sh updater $dir"
    return 0
  fi
  command -v systemctl >/dev/null || { echo "未找到 systemd，跳过升级助手（仍可按部署手册手动升级）"; return 0; }
  [ -f "$dir/.env" ] && [ -f "$dir/docker-compose.yml" ] || { echo "$dir 下没有 .env 和 docker-compose.yml，不是 Bastion 安装目录"; return 1; }
  install -D -m 755 "$PKG_DIR/updater/bastion-updater" /usr/local/libexec/bastion/bastion-updater
  sed "s#@INSTALL_DIR@#$dir#g" "$PKG_DIR/updater/bastion-updater.service" > /etc/systemd/system/bastion-updater.service
  systemctl daemon-reload
  systemctl enable bastion-updater >/dev/null 2>&1
  systemctl restart bastion-updater
  echo "升级助手已安装并启动（systemctl status bastion-updater）"
}

if [ "${1:-}" = "updater" ]; then
  target=$(cd "${2:-.}" && pwd)
  [ "$(id -u)" -eq 0 ] || { echo "请以 root 执行：sudo $0 updater ${2:-}"; exit 1; }
  install_updater "$target"
  exit 0
fi

command -v docker >/dev/null || { echo "需要先安装 Docker 与 docker compose 插件"; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "需要 docker compose 插件（docker compose version 无输出）"; exit 1; }
[ -s /etc/machine-id ] || { echo "/etc/machine-id 不存在或为空，授权无法绑定本机（可执行 systemd-machine-id-setup 生成）"; exit 1; }

echo "导入镜像..."
gunzip -c images.tar.gz | docker load

if [ ! -f .env ]; then
  cp .env.example .env
  chmod 600 .env
  # 固定 compose 项目名：容器名不随解压目录（版本号）变化
  printf '\n# Compose 项目名，保持容器名稳定\nCOMPOSE_PROJECT_NAME=bastion\n' >> .env
  echo "已生成 .env"
  new_install=1
fi
# 数据目录含数据库、加密密钥、录像：只允许 root 访问。录像和网盘目录先建好，供 guacd 单独挂载
mkdir -p data/recording data/drive
chmod 700 data

# 新装默认启用 HTTPS：生成自签证书（登录密码、令牌和会话内容不在网络上明文传输）。
# 可替换为正式证书（同路径覆盖后重启）；升级不会改动已有安装的 HTTP/HTTPS 设置
if [ "${new_install:-0}" = 1 ] && command -v openssl >/dev/null 2>&1; then
  mkdir -p data/tls
  if openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=bastion" \
    -keyout data/tls/key.pem -out data/tls/cert.pem >/dev/null 2>&1; then
    chmod 600 data/tls/key.pem
    printf '\n# HTTPS 证书（容器内路径），留空改用 HTTP\nBASTION_TLS_CERT=/usr/local/next-terminal/data/tls/cert.pem\nBASTION_TLS_KEY=/usr/local/next-terminal/data/tls/key.pem\n' >> .env
    echo "已生成自签 HTTPS 证书：data/tls/（浏览器会提示证书不受信任，可替换为正式证书）"
  else
    echo "生成 HTTPS 证书失败，先使用 HTTP 启动"
  fi
fi

# 升级助手在首次启动前准备好与容器共享的 ./updater 目录
install_updater "$PKG_DIR"
mkdir -p updater

docker compose up -d
port=$(grep '^BASTION_PORT=' .env | cut -d= -f2)
port=${port##*:}
scheme=http
grep -q '^BASTION_TLS_CERT=.' .env && scheme=https
echo "启动完成。访问 ${scheme}://<本机IP>:${port:-8088}"
[ "$scheme" = http ] && echo "注意：当前使用 HTTP，登录密码和会话内容会明文传输。建议配置证书（见部署手册）"
echo "初始管理员账号 admin，密码见：cat data/initial-admin-password（登录后修改密码，该文件会自动删除）"
