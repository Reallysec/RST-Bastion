#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

# 构建 Linux amd64 二进制：先构建前端（web-next，输出到 server/resource/build），再嵌入到 Go 程序
set -e

echo "build web..."
if [ "${EDITION:-}" = community ] && [ -d web-next/src/ee ]; then
  # 社区版不带前端企业代码：在去掉 src/ee 的副本里构建
  rm -rf dist/web-ce && mkdir -p dist/web-ce/web-next
  tar -C web-next --exclude=./node_modules --exclude=./src/ee -cf - . | tar -C dist/web-ce/web-next -xf -
  (cd dist/web-ce/web-next && npm ci && npm run build)
  rm -rf server/resource/build && mv dist/web-ce/server/resource/build server/resource/build
  rm -rf dist/web-ce
else
  (cd web-next && npm ci && npm run build)
fi
echo "build web success"

echo "build api..."
go mod tidy
# 源码里有企业代码时构建企业版；EDITION=community 强制构建社区版
tags=(); if [ "${EDITION:-}" != community ] && [ -f main_ee.go ]; then tags=(-tags ee); fi
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build "${tags[@]}" -ldflags '-s -w' -o next-terminal .
command -v upx >/dev/null && upx next-terminal || true

rm -rf server/resource/build
echo "build api success"
