#!/usr/bin/env bash
#
# 回退 API 示例(docker compose): 演示一次完整的"发版 -> 回退"与"发版和回退冲突"。
#   1) 启动(patrol v1 + api)并采样运行中的 v1
#   2) 正常发版: 发布目录换版为 v2(沿用现有脚本, 运行中的 v1 不受影响)
#   3) 值班员查 GET /release/patrol 的发布标识
#   4) 带标识 + 当前采样号受理回退(准备备件; 期间发版/换样都可继续)
#   5) 冲突: 再次发版(内容完全相同) -> 发布标识已变 -> 切换返回 409
#   6) 重新查标识、重新受理、切换成功 -> /release/patrol 回到采样里的 v1
#   7) 正在运行的巡检照常; 重启 patrol 后运行的是采样里的程序(v1)
#
# 依赖: docker compose、curl、jq。用法: bash examples/rollback-demo.sh
set -euo pipefail
cd "$(dirname "$0")/.."
API=${API:-http://127.0.0.1:8080}

step() { printf '\n=== %s ===\n' "$*"; }
identity() { docker compose logs patrol 2>/dev/null | grep '^IDENTITY ' | tail -1 | sed 's/^IDENTITY //'; }
wait_api() { for _ in $(seq 60); do curl -fsS "$API/healthz" >/dev/null 2>&1 && return; sleep 1; done; echo "API 未就绪"; exit 1; }

step "1. 启动(patrol v1 + api)"
docker compose up -d --build
wait_api
sleep 2   # 等 patrol 打印 IDENTITY/REPORT

step "2. 采样运行中的 v1: POST /v1/samples"
ID=$(identity)
echo "IDENTITY $ID"
REQ=$(jq -n -c --argjson pid "$(jq -r .pid <<<"$ID")" --argjson st "$(jq -r .start_time <<<"$ID")" \
      --arg bid "$(jq -r .boot_id <<<"$ID")" '{pid:$pid,start_time:$st,boot_id:$bid,addresses:[]}')
RESP=$(curl -sS -X POST "$API/v1/samples" -H 'Content-Type: application/json' -d "$REQ")
echo "$RESP" | jq '{sample_id, exe_path}'
S1=$(jq -r .sample_id <<<"$RESP")

step "3. 正常发版: 发布目录换版为 v2(沿用现有脚本)"
docker compose exec -T patrol /opt/swap-to-v2.sh

step "4. 值班员查询发布标识: GET /release/patrol"
REL1=$(curl -sS "$API/release/patrol")
echo "$REL1" | jq .
RID1=$(jq -r .release_id <<<"$REL1")

step "5. 受理回退: POST /v1/rollbacks(发布标识 + 当前采样号)"
RESP=$(curl -sS -X POST "$API/v1/rollbacks" -H 'Content-Type: application/json' \
       -d "$(jq -n -c --arg s "$S1" --arg r "$RID1" '{sample_id:$s,expected_release_id:$r}')")
echo "$RESP" | jq .
RB1=$(jq -r .ticket_id <<<"$RESP")

step "6. 冲突: 再次发版(内容完全相同的 v2) -> 发布标识已变"
docker compose exec -T patrol /opt/swap-to-v2.sh
REL2=$(curl -sS "$API/release/patrol")
echo "$REL2" | jq .
RID2=$(jq -r .release_id <<<"$REL2")
jq -n --arg a "$RID1" --arg b "$RID2" \
      --arg sa "$(jq -r .content_sha256 <<<"$REL1")" --arg sb "$(jq -r .content_sha256 <<<"$REL2")" \
   '{release_id_before:$a, release_id_after:$b, id_changed:($a!=$b), same_content:($sa==$sb)}'

step "7. 切换回退 -> 409 release_changed(即使重发内容相同)"
OUT=$(mktemp)
CODE=$(curl -sS -o "$OUT" -w '%{http_code}' -X POST "$API/v1/rollbacks/$RB1/apply" \
       -H 'Content-Type: application/json' -d "$(jq -n -c --arg r "$RID1" '{expected_release_id:$r}')")
jq . < "$OUT"
echo "HTTP $CODE"
[ "$CODE" = 409 ] || { echo "FAIL: 期望 409, 实际 $CODE"; exit 1; }
rm -f "$OUT"

step "8. 重新查标识、重新受理、切换成功"
RESP=$(curl -sS -X POST "$API/v1/rollbacks" -H 'Content-Type: application/json' \
       -d "$(jq -n -c --arg s "$S1" --arg r "$RID2" '{sample_id:$s,expected_release_id:$r}')")
RB2=$(jq -r .ticket_id <<<"$RESP")
echo "ticket=$RB2"
curl -sS -X POST "$API/v1/rollbacks/$RB2/apply" -H 'Content-Type: application/json' -d '{}' | jq .

step "9. 校验: /release/patrol 已是采样里的 v1(内容哈希一致)"
V1_SHA=$(docker compose exec -T patrol sha256sum /opt/patrol-v1 | cut -d' ' -f1)
NOW=$(curl -sS "$API/release/patrol")
echo "$NOW" | jq .
jq -e --arg v1 "$V1_SHA" '.content_sha256 == $v1' <<<"$NOW" >/dev/null \
  && echo "OK: 发布文件内容 == v1" || { echo "FAIL: 发布文件不是 v1"; exit 1; }

step "10. 正在运行的巡检照常(仍 REPORT version=1), 重启后运行采样里的 v1"
docker compose logs patrol 2>/dev/null | grep '^REPORT ' | tail -1
docker compose restart patrol >/dev/null
sleep 2
docker compose logs patrol 2>/dev/null | grep '^PATROL v' | tail -2

echo
echo "回退演示完成。清理: docker compose down -v"
