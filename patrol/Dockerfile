# 两版巡检程序: 同一份源码树编译出 v1/v2 两个 PIE + 调试信息的可执行文件
FROM gcc:13-bookworm AS build
WORKDIR /src
COPY src/ ./
RUN gcc -g -O2 -fPIE -pie -o patrol-v1 patrol_v1.c \
 && gcc -g -O2 -fPIE -pie -o patrol-v2 patrol_v2.c

FROM debian:bookworm-slim
COPY --from=build /src/patrol-v1 /src/patrol-v2 /opt/
COPY entrypoint.sh swap-to-v2.sh /opt/
RUN chmod +x /opt/entrypoint.sh /opt/swap-to-v2.sh

# /release 是"发布目录"(命名卷): 首启放入 v1, 换版用 /opt/swap-to-v2.sh
ENTRYPOINT ["/opt/entrypoint.sh"]
