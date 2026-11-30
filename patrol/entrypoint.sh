#!/bin/sh
# 发布目录 /release 为空时放入 v1; 之后目录里是哪版就运行哪版(模拟换版后重启)。
set -eu
if [ ! -x /release/patrol ]; then
    cp /opt/patrol-v1 /release/patrol
    echo "release dir initialized with patrol v1"
fi
exec /release/patrol
