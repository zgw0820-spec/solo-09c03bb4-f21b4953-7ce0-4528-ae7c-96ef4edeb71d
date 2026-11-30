#!/bin/sh
# 模拟发布目录换版: 原子替换 /release/patrol 为 v2。
# 正在运行的 v1 进程不受影响: 其 /proc/<pid>/exe 仍指向旧 inode(显示 "(deleted)"),
# 诊断 API 采样到的仍是 v1 的 ELF。
set -eu
cp /opt/patrol-v2 /release/.patrol.new
mv /release/.patrol.new /release/patrol
echo "release dir now holds patrol v2; the running process still executes v1"
