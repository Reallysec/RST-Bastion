# Bastion 使用的 guacd：Apache Guacamole 官方镜像，加上中文字体。等宽字体用镜像自带的 DejaVu Sans Mono。
# 不执行 RUN：fontconfig 运行时会扫描到新加的字体，所以构建 arm64 镜像也不需要 CPU 模拟。
#   docker buildx build --platform linux/arm64 -f guacd/Dockerfile -t bastion-guacd:1.6.0 .
FROM guacamole/guacd:1.6.0@sha256:8974eaa9ba32f713daf311e7cc8cd7e4cdfba1edea39eed75524e78ef4b08f4f

COPY guacd/fonts/SourceHanSansCN-Regular.otf /usr/share/fonts/bastion/
COPY guacd/fonts/50-bastion-menlo.conf /etc/fonts/conf.d/

# 官方镜像默认以 guacd（uid 1000）运行；录像和网盘目录由 Bastion（root）创建并与 guacd 共享，
# 普通用户写不进去，所以和原来一样以 root 运行。
USER root
