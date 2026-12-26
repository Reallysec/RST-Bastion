#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

# 为一个架构构建 Bastion 离线安装包。
# 用法：[BASTION_RELEASE_KEY=<私钥>] deploy/package.sh <版本号> <amd64|arm64>
# 产物：dist/bastion-<版本>-linux-<arch>.tar.gz，内含镜像、compose、安装脚本、升级助手。
#
# 设置 BASTION_RELEASE_KEY（relsign keygen 生成的 Ed25519 私钥）时，另外在 dist/releases/ 下生成在线更新的目录：
#   <版本>/  离线安装包、Bastion 镜像（各带 .sig）
#   images/  guacd 镜像，按镜像内容身份命名（内容不变的版本之间共用同一个文件）
#   latest.json + latest.json.sig：覆盖这个版本已构建的所有架构
# 更新说明取自 server/release/notes/（写法见其中的 README.md），签名打包时必须有这个版本的说明。
# 可选：BASTION_RELEASE_MIN_UPGRADE_FROM（可直接升级的最低版本）。
# 不设置私钥时只生成不签名的离线包：它不能用于一键升级，也不会发布在线版本信息。
#
# guacd 镜像（guacd/Dockerfile）和 Bastion 镜像的最终阶段都没有 RUN，构建另一种架构不需要 binfmt/QEMU。
set -euo pipefail

VERSION=${1:?version required}
ARCH=${2:?arch required (amd64|arm64)}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT="$ROOT/dist/bastion-$VERSION-linux-$ARCH"
RELEASES="$ROOT/dist/releases"
META="$ROOT/dist/release-meta/$VERSION" # 各架构的版本清单输入（不上传）
GUACD_VERSION=1.6.0
GUACD_IMAGE="bastion-guacd:$GUACD_VERSION"
KEY=${BASTION_RELEASE_KEY:-}

if [ -n "$KEY" ] && [ "${KEY#op://}" = "$KEY" ] && [ ! -r "$KEY" ]; then # op:// 引用由 relsign 通过 1Password CLI 读取
  echo "BASTION_RELEASE_KEY=$KEY 不可读" >&2
  exit 1
fi
if [ -z "$KEY" ]; then
  echo "WARNING: BASTION_RELEASE_KEY 未设置，生成的是不签名的离线包（不能一键升级，也没有在线版本信息）" >&2
fi

RELSIGN="$ROOT/dist/relsign$(cd "$ROOT" && go env GOEXE)"
mkdir -p "$ROOT/dist"
(cd "$ROOT" && go build -o "$RELSIGN" ./cmd/relsign)
NOTES_DIR="$ROOT/server/release/notes"
HAVE_NOTES=1
if ! "$RELSIGN" notes -dir "$NOTES_DIR" -version "$VERSION"; then # 构建镜像很慢，先检查说明
  [ -z "$KEY" ] || exit 1
  echo "WARNING: 离线包里没有更新说明" >&2
  HAVE_NOTES=
fi

rm -rf "$OUT" && mkdir -p "$OUT"
# 用独立的 docker-container 构建器：它按目标平台拉取基础镜像。Docker Desktop 默认构建器会直接用本地已有的
# 同名镜像（通常是 amd64），构建出标着 arm64、里面却是 x86-64 程序的镜像。
BUILDER=bastion-builder
docker buildx inspect "$BUILDER" >/dev/null 2>&1 || docker buildx create --name "$BUILDER" --driver docker-container >/dev/null
docker buildx build --builder "$BUILDER" --platform "linux/$ARCH" --build-arg VERSION="$VERSION" \
  -t "bastion:$VERSION" --load "$ROOT"
docker buildx build --builder "$BUILDER" --platform "linux/$ARCH" -f "$ROOT/guacd/Dockerfile" \
  -t "$GUACD_IMAGE" --load "$ROOT"
docker save --platform "linux/$ARCH" "bastion:$VERSION" "$GUACD_IMAGE" | gzip > "$OUT/images.tar.gz"

cp "$ROOT/deploy/docker-compose.yml" "$ROOT/deploy/install.sh" "$OUT/"
sed -e "s/^BASTION_VERSION=.*/BASTION_VERSION=$VERSION/" -e "s/^BASTION_GUACD_VERSION=.*/BASTION_GUACD_VERSION=$GUACD_VERSION/" \
  "$ROOT/deploy/.env.example" > "$OUT/.env.example"
# 宿主机升级助手（控制台一键升级），由 install.sh 安装为 systemd 服务
mkdir -p "$OUT/updater"
TAGS=; [ -f "$ROOT/main_ee.go" ] && TAGS=ee # 与 Dockerfile 一致：决定没设 UPDATE_URL 时的更新地址
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -tags "$TAGS" -trimpath -ldflags "-s -w -X main.Version=$VERSION" \
  -o "$OUT/updater/bastion-updater" ./cmd/bastion-updater)
cp "$ROOT/deploy/bastion-updater.service" "$OUT/updater/"
cp "$ROOT/docs/DEPLOY.md" "$OUT/部署手册.md"
[ -z "$HAVE_NOTES" ] || "$RELSIGN" notes -dir "$NOTES_DIR" -version "$VERSION" -out "$OUT/release-notes.json"
mkdir -p "$OUT/LICENSES"
cp "$ROOT/LICENSE" "$ROOT/LICENSE-COMMERCIAL.md" "$ROOT/NOTICE" "$ROOT/THIRD-PARTY-NOTICES.md" "$OUT/"
cp "$ROOT/LICENSES/Apache-2.0.txt" "$OUT/LICENSES/"
# 在 Windows 上构建时文件系统没有可执行位：显式设置权限和属主，普通文件 644，安装脚本和升级助手 755
NAME=$(basename "$OUT")
TAROPTS=(--owner=0 --group=0 --numeric-owner)
EXEC=("$NAME/install.sh" "$NAME/updater/bastion-updater")
rm -f "$OUT.tar" "$OUT.tar.gz"
tar -C "$ROOT/dist" "${TAROPTS[@]}" --mode='u=rwX,go=rX' "${EXEC[@]/#/--exclude=}" -cf "$OUT.tar" "$NAME"
tar -C "$ROOT/dist" "${TAROPTS[@]}" --mode=755 -rf "$OUT.tar" "${EXEC[@]}"
gzip -f "$OUT.tar"
echo "built $OUT.tar.gz"

[ -n "$KEY" ] || exit 0

# ---------------------------------------------------------------- 在线更新目录
VDIR="$RELEASES/$VERSION"
IDIR="$RELEASES/images"
mkdir -p "$VDIR" "$IDIR" "$META"

# 离线安装包（内网客户和手动升级用）
cp "$OUT.tar.gz" "$VDIR/"
PKG="$VDIR/$NAME.tar.gz"
# Bastion 镜像单独一份：在线升级只下载有变化的镜像
SRV_IMG="$VDIR/bastion-$VERSION-linux-$ARCH.image.tar.gz"
docker save --platform "linux/$ARCH" "bastion:$VERSION" | gzip -n > "$SRV_IMG"
# guacd 按内容身份（层 diff ID，见 server/release/image.go）命名：内容相同的版本共用一个文件，已存在就不再生成
G_TMP="$IDIR/.guacd-$ARCH.tmp"
docker save --platform "linux/$ARCH" "$GUACD_IMAGE" | gzip -n > "$G_TMP"
G_ROOTFS=$("$RELSIGN" rootfs "$G_TMP")
G_SHORT=$(printf '%s' "${G_ROOTFS#sha256:}" | cut -c1-16)
G_IMG="$IDIR/bastion-guacd-$GUACD_VERSION-linux-$ARCH-$G_SHORT.image.tar.gz"
if [ -s "$G_IMG" ]; then rm -f "$G_TMP"; else mv "$G_TMP" "$G_IMG"; fi
"$RELSIGN" sign -key "$KEY" "$PKG" "$SRV_IMG" "$G_IMG" >/dev/null

# 这个架构的清单输入；latest.json 覆盖已构建的所有架构
cat > "$META/$ARCH.args" <<EOF
server:linux:$ARCH=$PKG
image:linux:$ARCH:bastion:$VERSION=$SRV_IMG
image:linux:$ARCH:bastion-guacd:$GUACD_VERSION=$G_IMG
EOF
ARTIFACTS=()
while IFS= read -r line; do
  [ -n "$line" ] && ARTIFACTS+=("$line")
done < <(cat "$META"/*.args)
MANIFEST_FLAGS=(-notes-dir "$NOTES_DIR")
[ -n "${BASTION_RELEASE_MIN_UPGRADE_FROM:-}" ] && MANIFEST_FLAGS+=(-min-upgrade-from "$BASTION_RELEASE_MIN_UPGRADE_FROM")
"$RELSIGN" manifest -key "$KEY" -version "$VERSION" -out "$RELEASES/latest.json" \
  "${MANIFEST_FLAGS[@]}" "${ARTIFACTS[@]}" >/dev/null

cat <<EOF

$VERSION（linux/$ARCH）的发布文件在 $RELEASES：
$(cd "$RELEASES" && find "$VERSION" images -type f | sort | sed 's/^/  /')
  latest.json
  latest.json.sig

上传到自己的发布站：relsign upload -bucket <桶> -region <地域> -dir dist/releases（需要 RST_COS_SECRET_ID / RST_COS_SECRET_KEY）。
两种架构都要进 latest.json 时，先构建另一种架构再发布。
EOF
