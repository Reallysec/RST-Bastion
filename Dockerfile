# syntax=docker/dockerfile:1
# 构建 Bastion 镜像：前端（web-next）嵌入单个静态 Go 程序。
#
# 交叉构建：前端和 Go 程序都在构建机自己的平台上编译（前端与架构无关，Go 交叉编译），
# 最终阶段不执行任何命令，所以在 amd64 机器上构建 linux/arm64 镜像不需要 CPU 模拟。
#   docker buildx build --platform linux/arm64 --build-arg VERSION=1.4.0 -t bastion:1.4.0 .

# 基础镜像按 digest 固定：同一版本重复构建得到相同内容（tag 会被重新推送）
FROM --platform=$BUILDPLATFORM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a AS web
ARG EDITION=
WORKDIR /src/web-next
COPY web-next/package.json web-next/package-lock.json ./
RUN npm ci
COPY web-next/ ./
# 输出到 /src/server/resource/build（见 vite.config.ts 的 outDir）；社区版不带 src/ee
RUN if [ "$EDITION" = community ]; then rm -rf src/ee; fi; npm run build

FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS server
ARG VERSION=dev
ARG TARGETOS TARGETARCH
# 源码里有企业代码（main_ee.go）时构建企业版；EDITION=community 强制构建社区版
ARG EDITION=
ARG GOPROXY=https://goproxy.cn,direct
ENV GOPROXY=$GOPROXY
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/server/resource/build ./server/resource/build
# timetzdata：时区数据编进程序，最终镜像不需要安装 tzdata（TZ 环境变量照常生效）
RUN tags=timetzdata; if [ "$EDITION" != community ] && [ -f main_ee.go ]; then tags="$tags,ee"; fi; \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -tags "$tags" -trimpath \
    -ldflags "-s -w -X next-terminal/server/branding.Release=${VERSION}" -o /out/next-terminal .
# 本版本的宿主机升级助手（与镜像同架构），一键升级时由旧版本的助手取出并替换自己
RUN tags=; if [ "$EDITION" != community ] && [ -f main_ee.go ]; then tags=ee; fi; \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -tags "$tags" -trimpath \
    -ldflags "-s -w -X main.Version=${VERSION}" -o /out/bastion-updater ./cmd/bastion-updater

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
# 最终阶段不执行 RUN（见上）。CA 证书由基础镜像自带（ca-certificates-bundle）。
ENV TZ=Asia/Shanghai \
    DB=sqlite \
    SQLITE_FILE=/usr/local/next-terminal/data/sqlite/next-terminal.db \
    SERVER_ADDR=0.0.0.0:8088 \
    SSHD_ADDR=0.0.0.0:8089
WORKDIR /usr/local/next-terminal
COPY --from=server /out/next-terminal ./next-terminal
# 本版本的部署文件：一键升级时宿主机上的升级助手从（已验签的）镜像里读取
COPY deploy/docker-compose.yml /usr/local/share/bastion/deploy/
COPY --from=server /out/bastion-updater /usr/local/share/bastion/deploy/bastion-updater
# 上游来源与许可证声明：Apache-2.0 要求随分发提供
COPY LICENSE NOTICE THIRD-PARTY-NOTICES.md LICENSE-COMMERCIAL.md LICENSES/Apache-2.0.txt /usr/local/share/bastion/licenses/
EXPOSE 8088 8089
ENTRYPOINT ["./next-terminal"]
