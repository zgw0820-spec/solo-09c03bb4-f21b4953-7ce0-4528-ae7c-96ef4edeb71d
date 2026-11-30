#!/usr/bin/env bash
#
# API 示例: 用 docker compose 走一遍完整诊断流程。
#   1) 启动 patrol(v1) 与诊断 API
#   2) 采样并解析巡检进程上报的地址
#   3) 发布目录换版为 v2, 旧进程仍按运行中的 v1 解析
#   4) 进程退出后凭采样号复查
#   5) 重启后跑 v2, 只保留最近一次成功采样
#
# 依赖: docker compose、curl、jq。用法: bash examples/demo.sh
set -euo pipefail
cd "$(dirname "$0")/.."
API=${API:-http://127.0.0.1:8080}

step() { printf '\n=== %s ===\n' "$*"; }
identity() { docker compose logs patrol 2>/dev/null | grep '^IDENTITY ' | tail -1 | sed 's/^IDENTITY //'; }
report()   { docker compose logs patrol 2>/dev/null | grep '^REPORT '   | tail -1; }
addr()     { report | grep -oE "$1=0x[0-9a-f]+" | cut -d= -f2; }
wait_api() { for _ in $(seq 60); do curl -fsS "$API/healthz" >/dev/null 2>&1 && return; sleep 1; done; echo "API 未就绪"; exit 1; }

step "1. 启动(patrol v1 + api)"
docker compose up -d --build
wait_api
sleep 2   # 等 patrol 打印 IDENTITY/REPORT

step "2. 巡检进程身份与其上报的指令地址"
identity
report

ID=$(identity)
PID=$(jq -r .pid <<<"$ID")
ST=$(jq -r .start_time <<<"$ID")
BID=$(jq -r .boot_id <<<"$ID")
ADDRS=$(report | grep -oE '(check_disk|check_memory|patrol_once|libc_printf)=0x[0-9a-f]+' | cut -d= -f2 | jq -R . | jq -sc .)
REQ=$(jq -n --argjson pid "$PID" --argjson st "$ST" --arg bid "$BID" --argjson addrs "$ADDRS" \
      '{pid:$pid,start_time:$st,boot_id:$bid,addresses:$addrs}')

step "3. 采样并解析: POST /v1/samples"
echo "$REQ" | jq .
RESP=$(curl -sS -X POST "$API/v1/samples" -H 'Content-Type: application/json' -d "$REQ")
echo "$RESP" | jq .
S1=$(jq -r .sample_id <<<"$RESP")

step "4. 发布目录换版为 v2(运行中的 v1 进程不受影响)"
docker compose exec -T patrol /opt/swap-to-v2.sh

step "5. 换版后再次采样同一进程: 仍按运行中的 v1 解析(exe_path 带 deleted)"
RESP=$(curl -sS -X POST "$API/v1/samples" -H 'Content-Type: application/json' -d "$REQ")
echo "$RESP" | jq '{sample_id, exe_path, resolved}'
S2=$(jq -r .sample_id <<<"$RESP")

step "6. 旧采样号已退役(只留最近一次成功采样)"
curl -sS -X POST "$API/v1/samples/$S1/resolve" -H 'Content-Type: application/json' \
     -d '{"addresses":["0x1"]}' | jq .

step "7. 进程退出后凭采样号复查"
docker compose stop patrol
curl -sS -X POST "$API/v1/samples/$S2/resolve" -H 'Content-Type: application/json' \
     -d "$(jq -n --arg a "$(addr check_disk)" '{addresses:[$a]}')" | jq .

step "8. 重启 patrol(发布目录已是 v2)并重新接入 api"
docker compose start patrol
docker compose restart api   # api 需重新挂到 patrol 的新 PID 命名空间
wait_api
sleep 2

step "9. 采样 v2 进程: 解析到 v2 源码(boot_id 字段可省略)"
ID=$(identity)
PID=$(jq -r .pid <<<"$ID")
ST=$(jq -r .start_time <<<"$ID")
ADDRS=$(report | grep -oE '(check_disk|check_network)=0x[0-9a-f]+' | cut -d= -f2 | jq -R . | jq -sc .)
REQ=$(jq -n --argjson pid "$PID" --argjson st "$ST" --argjson addrs "$ADDRS" \
      '{pid:$pid,start_time:$st,addresses:$addrs}')
curl -sS -X POST "$API/v1/samples" -H 'Content-Type: application/json' -d "$REQ" \
     | jq '{sample_id, resolved}'

step "10. 当前采样"
curl -sS "$API/v1/samples/current" | jq '{sample_id, pid, exe_path, created_at}'

echo
echo "演示完成。清理: docker compose down -v"
