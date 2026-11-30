#!/usr/bin/env bash
#
# 宿主机端到端自测(不依赖 docker):
#   1. 编译 patrol v1/v2(PIE + 调试信息)、一个非 PIE 程序;
#   2. 运行 v1, 然后把发布目录同路径换版成 v2(原子替换);
#   3. 启动诊断 API, 验证: 换版后仍按运行中的 v1 解析、进程退出后可凭采样号复查、
#      只留最近一次成功采样、换样时进行中的解析继续用原采样、各类失败路径;
#   4. 回退: 发布标识查询、受理回退(备件准备)、同内容重发导致标识变化 -> 切换 409、
#      重新受理后切换成功、下次启动运行采样里的程序、准备失败/非发布路径/未知单号。
#
# 依赖: gcc addr2line curl jq, 以及可 import fastapi/uvicorn/elftools 的 Python。
# 用法: PYTHON=/path/to/python [PORT=8123] bash tests/selftest.sh
set -euo pipefail

WS=$(cd "$(dirname "$0")/.." && pwd)
PYTHON=${PYTHON:-python3}
PORT=${PORT:-8123}
API="http://127.0.0.1:$PORT"
BIG_ADDRESSES=${BIG_ADDRESSES:-300000}

ROOT=$(mktemp -d /tmp/diag-selftest.XXXXXX)
FAILS=0
PIDS=()

say()  { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; FAILS=$((FAILS+1)); }
check(){ [ "$2" = "$3" ] && ok "$1" || bad "$1 (expected=[$3] actual=[$2])"; }

cleanup() {
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
    wait 2>/dev/null || true
    if [ "$FAILS" -eq 0 ]; then rm -rf "$ROOT"; else echo "自测目录保留: $ROOT"; fi
}
trap cleanup EXIT

need() { command -v "$1" >/dev/null || { echo "缺少依赖: $1"; exit 2; }; }
need gcc; need addr2line; need curl; need jq
"$PYTHON" -c "import fastapi, uvicorn, elftools" 2>/dev/null || {
    echo "当前 PYTHON=$PYTHON 缺少 fastapi/uvicorn/pyelftools, 请用 PYTHON=... 指定"; exit 2; }

# ---------- 构建 ----------
say "构建巡检程序 v1/v2(PIE+调试信息)与非 PIE 程序"
gcc -g -O2 -fPIE -pie -o "$ROOT/patrol-v1" "$WS/patrol/src/patrol_v1.c" -I"$WS/patrol/src"
gcc -g -O2 -fPIE -pie -o "$ROOT/patrol-v2" "$WS/patrol/src/patrol_v2.c" -I"$WS/patrol/src"
printf '#include <unistd.h>\nint main(void){for(;;)pause();}\n' > "$ROOT/nopie.c"
gcc -g -O2 -no-pie -fno-pie -o "$ROOT/nopie" "$ROOT/nopie.c"
file "$ROOT/patrol-v1" | grep -q 'pie executable' && ok "patrol-v1 是 PIE" || bad "patrol-v1 不是 PIE"
file "$ROOT/nopie"    | grep -q 'pie executable' && bad "nopie 应是 ET_EXEC" || ok "nopie 非 PIE"

# ---------- 运行 v1, 然后发布目录换版为 v2 ----------
say "运行 v1, 随后发布目录同路径换版为 v2(进程仍跑 v1)"
mkdir -p "$ROOT/release"
cp "$ROOT/patrol-v1" "$ROOT/release/patrol"
"$ROOT/release/patrol" > "$ROOT/patrol1.log" 2>&1 &
PATROL1=$!; PIDS+=("$PATROL1")
for _ in $(seq 50); do grep -q '^IDENTITY ' "$ROOT/patrol1.log" 2>/dev/null && break; sleep 0.1; done
cp "$ROOT/patrol-v2" "$ROOT/release/.patrol.new"
mv "$ROOT/release/.patrol.new" "$ROOT/release/patrol"   # 原子换版
readlink "/proc/$PATROL1/exe" | grep -q '(deleted)$' \
    && ok "换版后 /proc/$PATROL1/exe 指向旧 inode(deleted)" \
    || bad "换版后 /proc/$PATROL1/exe 未显示 deleted"

# ---------- 启动诊断 API ----------
say "启动诊断 API"
SAMPLES_DIR="$ROOT/samples" RELEASE_DIR="$ROOT/release" MAX_ADDRESSES=600000 \
    "$PYTHON" -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT" --app-dir "$WS/api" \
    > "$ROOT/api.log" 2>&1 &
APIPID=$!; PIDS+=("$APIPID")
for _ in $(seq 100); do curl -fsS "$API/healthz" >/dev/null 2>&1 && break; sleep 0.2; done
curl -fsS "$API/healthz" >/dev/null && ok "API 已就绪" || { tail -20 "$ROOT/api.log"; exit 2; }

# ---------- 工具函数 ----------
post() { CODE=$(curl -sS -o "$ROOT/http.out" -w '%{http_code}' -X POST "$API$1" -H 'Content-Type: application/json' -d "$2"); BODY=$(cat "$ROOT/http.out"); }
get()  { CODE=$(curl -sS -o "$ROOT/http.out" -w '%{http_code}' "$API$1"); BODY=$(cat "$ROOT/http.out"); }
ident_field() { grep '^IDENTITY ' "$1" | tail -1 | sed 's/^IDENTITY //' | jq -r "$2"; }
addr_of() { grep '^REPORT ' "$1" | tail -1 | grep -oE "$2=0x[0-9a-f]+" | cut -d= -f2; }
mkbody() { # pid st bid addrs...
    local pid=$1 st=$2 bid=$3; shift 3
    jq -n -c --argjson pid "$pid" --argjson st "$st" --arg bid "$bid" \
       --argjson addrs "$(printf '%s\n' "$@" | jq -R . | jq -sc .)" \
       '{pid:$pid,start_time:$st,boot_id:$bid,addresses:$addrs}'
}
line_of() { grep -n "$2" "$1" | head -1 | cut -d: -f1; }
in_range() { [ "$1" -ge "$2" ] && [ "$1" -le "$3" ]; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }

V1_DISK=$(line_of "$WS/patrol/src/patrol_v1.c" 'static void check_disk')
V2_DISK=$(line_of "$WS/patrol/src/patrol_v2.c" 'static void check_disk')
[ "$V1_DISK" -ne "$V2_DISK" ] && ok "两版 check_disk 行号不同(v1=$V1_DISK v2=$V2_DISK)" || bad "两版行号未拉开"

PID1=$(ident_field "$ROOT/patrol1.log" .pid)
ST1=$(ident_field "$ROOT/patrol1.log" .start_time)
BID=$(ident_field "$ROOT/patrol1.log" .boot_id)
A_DISK1=$(addr_of "$ROOT/patrol1.log" check_disk)
A_MEM1=$(addr_of "$ROOT/patrol1.log" check_memory)
A_ONCE1=$(addr_of "$ROOT/patrol1.log" patrol_once)
A_LIBC1=$(addr_of "$ROOT/patrol1.log" libc_printf)

# ---------- T0: 尚无采样 ----------
say "T0 初始状态"
get /v1/samples/current
check "无采样时 current 返回 404" "$CODE" "404"

# ---------- T1: 换版后采样 v1 进程并解析 ----------
say "T1 发布目录已换版, 采样运行中的 v1 并解析地址"
post /v1/samples "$(mkbody "$PID1" "$ST1" "$BID" "$A_DISK1" "$A_MEM1" "$A_ONCE1" "$A_LIBC1" "0x1")"
check "采样+解析返回 201" "$CODE" "201"
S1=$(jq -r '.sample_id' <<<"$BODY")
[ -n "$S1" ] && [ "$S1" != null ] && ok "返回采样号 $S1" || bad "未返回采样号"
jq -r '.exe_path' <<<"$BODY" | grep -q '(deleted)$' \
    && ok "采样自运行中的旧版 ELF(exe_path 带 deleted)" \
    || bad "exe_path 未体现旧版: $(jq -r .exe_path <<<"$BODY")"
F=$(jq -r '.resolved[] | select(.function=="check_disk") | .file' <<<"$BODY")
L=$(jq -r '.resolved[] | select(.function=="check_disk") | .line' <<<"$BODY")
case "$F" in *patrol_v1.c) ok "check_disk 定位到 v1 源文件";; *) bad "check_disk 文件错误: $F";; esac
in_range "$L" "$V1_DISK" $((V1_DISK+6)) && ok "check_disk 行号 $L 落在 v1 范围[$V1_DISK,$((V1_DISK+6))]" || bad "check_disk 行号 $L 不在 v1 范围"
in_range "$L" "$V2_DISK" $((V2_DISK+6)) && bad "check_disk 行号 $L 落进了 v2 范围(误用新版 ELF)" || ok "未误用磁盘上的 v2 解析"
F=$(jq -r '.resolved[] | select(.function=="check_memory") | .file' <<<"$BODY")
case "$F" in *patrol_v1.c) ok "check_memory 定位到 v1 源文件";; *) bad "check_memory 文件错误: $F";; esac
jq -e '.resolved[] | select(.function=="patrol_once")' <<<"$BODY" >/dev/null && ok "patrol_once 已解析" || bad "patrol_once 未解析"
R=$(jq -r --arg a "$A_LIBC1" '.unresolved[] | select(.address==$a) | .reason' <<<"$BODY")
check "libc 地址单独标明" "$R" "not_in_main_program_mappings"
R=$(jq -r '.unresolved[] | select(.address=="0x1") | .reason' <<<"$BODY")
check "非法地址 0x1 单独标明" "$R" "not_in_main_program_mappings"

# ---------- T2/T3: 进程身份不符 ----------
say "T2/T3 进程身份不符 -> 采样失败"
post /v1/samples "$(mkbody "$PID1" $((ST1+1)) "$BID" "$A_DISK1")"
check "start_time 不符 -> 409" "$CODE" "409"
check "reason=identity_mismatch" "$(jq -r .detail.reason <<<"$BODY")" "identity_mismatch"
post /v1/samples "$(mkbody "$PID1" "$ST1" "00000000-0000-0000-0000-000000000000" "$A_DISK1")"
check "boot_id 不符 -> 409" "$CODE" "409"
check "reason=identity_mismatch" "$(jq -r .detail.reason <<<"$BODY")" "identity_mismatch"

# ---------- T4/T5: ELF 不支持 ----------
say "T4/T5 非 PIE / 无调试信息 -> 采样失败"
sleep 300 & SLEEPPID=$!; PIDS+=("$SLEEPPID")
ST_SLEEP=$(sed 's/^.*) //' "/proc/$SLEEPPID/stat" | awk '{print $20}')
post /v1/samples "$(mkbody "$SLEEPPID" "$ST_SLEEP" "$BID" "0x1")"
check "sleep(去调试信息) -> 422" "$CODE" "422"
check "reason=no_debug_info" "$(jq -r .detail.reason <<<"$BODY")" "no_debug_info"
"$ROOT/nopie" & NOPIEPID=$!; PIDS+=("$NOPIEPID")
ST_NOPIE=$(sed 's/^.*) //' "/proc/$NOPIEPID/stat" | awk '{print $20}')
post /v1/samples "$(mkbody "$NOPIEPID" "$ST_NOPIE" "$BID" "0x1")"
check "非 PIE -> 422" "$CODE" "422"
check "reason=not_pie" "$(jq -r .detail.reason <<<"$BODY")" "not_pie"
kill "$SLEEPPID" "$NOPIEPID" 2>/dev/null || true

# ---------- T6: 地址参数非法 ----------
say "T6 非法地址"
post /v1/samples "$(jq -n -c --argjson pid "$PID1" --argjson st "$ST1" '{pid:$pid,start_time:$st,addresses:["not-an-address"]}')"
check "非法地址 -> 422" "$CODE" "422"
check "reason=bad_address" "$(jq -r .detail.reason <<<"$BODY")" "bad_address"

# ---------- T7: 当前采样 ----------
say "T7 当前采样即最近一次成功采样"
get /v1/samples/current
check "current 返回 200" "$CODE" "200"
check "current == S1" "$(jq -r .sample_id <<<"$BODY")" "$S1"

# ---------- T8: 进程退出后凭采样号复查 ----------
say "T8 进程退出后凭采样号复查"
kill "$PATROL1"
for _ in $(seq 50); do kill -0 "$PATROL1" 2>/dev/null || break; sleep 0.1; done
kill -0 "$PATROL1" 2>/dev/null && bad "v1 进程未退出" || ok "v1 进程已退出"
post "/v1/samples/$S1/resolve" "$(jq -n -c --arg a "$A_DISK1" --arg b "$A_MEM1" '{addresses:[$a,$b]}')"
check "退出后复查返回 200" "$CODE" "200"
F=$(jq -r '.resolved[] | select(.function=="check_disk") | .file' <<<"$BODY")
case "$F" in *patrol_v1.c) ok "退出后仍定位到 v1 源文件";; *) bad "退出后复查文件错误: $F";; esac

# ---------- T9: 进程已退出, 再采样失败 ----------
say "T9 进程退出后再采样 -> 失败"
post /v1/samples "$(mkbody "$PID1" "$ST1" "$BID" "$A_DISK1")"
check "已退出进程 -> 404" "$CODE" "404"
check "reason=process_not_found" "$(jq -r .detail.reason <<<"$BODY")" "process_not_found"

# ---------- T10: 运行 v2, 采样解析到 v2 源码 ----------
say "T10 换版后的 v2 进程 -> 解析到 v2 源码"
"$ROOT/release/patrol" > "$ROOT/patrol2.log" 2>&1 &
PATROL2=$!; PIDS+=("$PATROL2")
for _ in $(seq 50); do grep -q '^IDENTITY ' "$ROOT/patrol2.log" 2>/dev/null && break; sleep 0.1; done
V2=$(ident_field "$ROOT/patrol2.log" .version)
check "现在运行的是 v2" "$V2" "2"
PID2=$(ident_field "$ROOT/patrol2.log" .pid)
ST2=$(ident_field "$ROOT/patrol2.log" .start_time)
A_DISK2=$(addr_of "$ROOT/patrol2.log" check_disk)
A_NET2=$(addr_of "$ROOT/patrol2.log" check_network)
post /v1/samples "$(mkbody "$PID2" "$ST2" "$BID" "$A_DISK2" "$A_NET2")"
check "v2 采样返回 201" "$CODE" "201"
S2=$(jq -r '.sample_id' <<<"$BODY")
F=$(jq -r '.resolved[] | select(.function=="check_disk") | .file' <<<"$BODY")
L=$(jq -r '.resolved[] | select(.function=="check_disk") | .line' <<<"$BODY")
case "$F" in *patrol_v2.c) ok "check_disk 定位到 v2 源文件";; *) bad "v2 check_disk 文件错误: $F";; esac
in_range "$L" "$V2_DISK" $((V2_DISK+6)) && ok "check_disk 行号 $L 落在 v2 范围[$V2_DISK,$((V2_DISK+6))]" || bad "v2 check_disk 行号 $L 不在 v2 范围"
jq -e '.resolved[] | select(.function=="check_network") | select(.file | test("patrol_v2.c$"))' <<<"$BODY" >/dev/null \
    && ok "v2 新增函数 check_network 已解析" || bad "check_network 未解析"

# ---------- T11: 只留最近一次成功采样 ----------
say "T11 旧采样号已退役"
post "/v1/samples/$S1/resolve" "$(jq -n -c --arg a "$A_DISK1" '{addresses:[$a]}')"
check "旧采样号 -> 404" "$CODE" "404"
check "reason=sample_not_found" "$(jq -r .detail.reason <<<"$BODY")" "sample_not_found"
[ -d "$ROOT/samples/$S1" ] && bad "旧采样目录未清理" || ok "旧采样目录已清理"

# ---------- T12: 换样时进行中的解析继续用原采样 ----------
say "T12 换样并发: 进行中的解析继续用原采样"
awk -v a="$A_DISK2" -v n="$BIG_ADDRESSES" 'BEGIN{for(i=0;i<n;i++)print a}' > "$ROOT/addrs.txt"
jq -n -c --rawfile addrs "$ROOT/addrs.txt" '{addresses:($addrs|split("\n")|map(select(length>0)))}' > "$ROOT/big.json"
curl -sS -o "$ROOT/bg.out" -w '%{http_code}' -X POST "$API/v1/samples/$S2/resolve" \
    -H 'Content-Type: application/json' --data-binary @"$ROOT/big.json" > "$ROOT/bg.code" 2>"$ROOT/bg.err" &
BG=$!
sleep 0.5   # 等后台解析开始(已持有 S2 引用)
post /v1/samples "$(mkbody "$PID2" "$ST2" "$BID" "$A_DISK2")"
check "换样返回 201" "$CODE" "201"
S3=$(jq -r '.sample_id' <<<"$BODY")
wait "$BG"
check "后台大解析完成返回 200(继续用原采样)" "$(cat "$ROOT/bg.code")" "200"
jq -e '.resolved[0].file | test("patrol_v2.c$")' < "$ROOT/bg.out" >/dev/null \
    && ok "后台解析结果来自原采样 S2" || bad "后台解析结果异常: $(head -c 200 "$ROOT/bg.out")"
post "/v1/samples/$S2/resolve" "$(jq -n -c --arg a "$A_DISK2" '{addresses:[$a]}')"
check "换样后旧采样号 -> 404" "$CODE" "404"
get /v1/samples/current
check "current == S3" "$(jq -r .sample_id <<<"$BODY")" "$S3"
[ -d "$ROOT/samples/$S2" ] && bad "S2 目录未在引用归零后清理" || ok "S2 目录已在引用归零后清理"

# ---------- T13: API 重启后凭采样号复查(采样持久化) ----------
say "T13 API 重启后凭采样号复查"
kill "$APIPID"
wait "$APIPID" 2>/dev/null || true
SAMPLES_DIR="$ROOT/samples" RELEASE_DIR="$ROOT/release" MAX_ADDRESSES=600000 \
    "$PYTHON" -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT" --app-dir "$WS/api" \
    >> "$ROOT/api.log" 2>&1 &
APIPID=$!; PIDS+=("$APIPID")
for _ in $(seq 100); do curl -fsS "$API/healthz" >/dev/null 2>&1 && break; sleep 0.2; done
get /v1/samples/current
check "重启后 current 仍为 S3" "$(jq -r .sample_id <<<"$BODY")" "$S3"
post "/v1/samples/$S3/resolve" "$(jq -n -c --arg a "$A_DISK2" '{addresses:[$a]}')"
check "重启后复查返回 200" "$CODE" "200"
jq -e '.resolved[0].file | test("patrol_v2.c$")' <<<"$BODY" >/dev/null \
    && ok "重启后解析结果正确" || bad "重启后解析异常"
[ -d "$ROOT/samples/$S1" ] && bad "重启恢复未清理旧采样 S1" || ok "重启恢复只保留最新采样"

# ---------- T14: 发布标识查询 ----------
say "T14 查询发布标识 GET /release/patrol"
get /release/patrol
check "查询发布标识返回 200" "$CODE" "200"
REL_V2=$(jq -r .release_id <<<"$BODY")
[ -n "$REL_V2" ] && [ "$REL_V2" != null ] && ok "发布标识 $REL_V2" || bad "未返回发布标识"
check "内容哈希 == patrol-v2" "$(jq -r .content_sha256 <<<"$BODY")" "$(sha_of "$ROOT/patrol-v2")"
get /release/patrol
check "未再发版时标识稳定" "$(jq -r .release_id <<<"$BODY")" "$REL_V2"
get /release/other
check "未知发布名 -> 404" "$CODE" "404"
check "reason=release_not_found" "$(jq -r .detail.reason <<<"$BODY")" "release_not_found"

# ---------- T15: 正常发版(重新发布 v1), 运行中的 v2 不受影响 ----------
say "T15 正常发版: 把 v1 重新发布到发布目录(运行中的 v2 照常)"
cp "$ROOT/patrol-v1" "$ROOT/release/.patrol.new"
mv "$ROOT/release/.patrol.new" "$ROOT/release/patrol"
get /release/patrol
REL_V1PUB=$(jq -r .release_id <<<"$BODY")
[ "$REL_V1PUB" != "$REL_V2" ] && ok "换版后发布标识已变" || bad "换版后发布标识未变"
check "内容哈希 == patrol-v1" "$(jq -r .content_sha256 <<<"$BODY")" "$(sha_of "$ROOT/patrol-v1")"
kill -0 "$PATROL2" 2>/dev/null && ok "运行中的 v2 进程照常" || bad "v2 进程异常退出"

# ---------- T16: 带陈旧发布标识受理回退 -> 409 ----------
say "T16 带陈旧发布标识受理回退 -> 409"
post /v1/rollbacks "$(jq -n -c --arg s "$S3" --arg r "$REL_V2" '{sample_id:$s,expected_release_id:$r}')"
check "陈旧标识 -> 409" "$CODE" "409"
check "reason=release_changed" "$(jq -r .detail.reason <<<"$BODY")" "release_changed"

# ---------- T17: 受理回退; 准备后换样继续, 工单仍用原采样 ----------
say "T17 受理回退(准备备件); 准备后换样照常, 原采样退役"
post /v1/rollbacks "$(jq -n -c --arg s "$S3" --arg r "$REL_V1PUB" '{sample_id:$s,expected_release_id:$r}')"
check "受理回退返回 201" "$CODE" "201"
RB1=$(jq -r .ticket_id <<<"$BODY")
[ -n "$RB1" ] && [ "$RB1" != null ] && ok "回退工单 $RB1" || bad "未返回工单号"
ls "$ROOT/release"/.rollback-* >/dev/null 2>&1 && ok "备件已落发布目录(隐藏文件)" || bad "备件文件未生成"
post /v1/samples "$(mkbody "$PID2" "$ST2" "$BID" "$A_DISK2")"
check "准备回退后换样返回 201" "$CODE" "201"
S3B=$(jq -r .sample_id <<<"$BODY")
post "/v1/samples/$S3/resolve" "$(jq -n -c --arg a "$A_DISK2" '{addresses:[$a]}')"
check "原采样 S3 已退役 -> 404" "$CODE" "404"

# ---------- T18: 发版与回退冲突: 同内容重发 -> 标识变 -> 切换 409 ----------
say "T18 冲突: 重新发布相同内容 -> 发布标识变 -> 切换 409"
cp "$ROOT/patrol-v1" "$ROOT/release/.patrol.new"
mv "$ROOT/release/.patrol.new" "$ROOT/release/patrol"
get /release/patrol
REL_V1PUB2=$(jq -r .release_id <<<"$BODY")
[ "$REL_V1PUB2" != "$REL_V1PUB" ] && ok "同内容重发, 发布标识仍变" || bad "同内容重发标识未变"
check "内容哈希不变(== patrol-v1)" "$(jq -r .content_sha256 <<<"$BODY")" "$(sha_of "$ROOT/patrol-v1")"
post "/v1/rollbacks/$RB1/apply" '{}'
check "标识已变 -> 切换 409" "$CODE" "409"
check "reason=release_changed" "$(jq -r .detail.reason <<<"$BODY")" "release_changed"
check "已生效发布文件不变(仍 v1)" "$(sha_of "$ROOT/release/patrol")" "$(sha_of "$ROOT/patrol-v1")"

# ---------- T19: 重新受理并切换成功 ----------
say "T19 重新受理并切换: 一次切换到完整的采样程序, 运行中的巡检照常"
post /v1/rollbacks "$(jq -n -c --arg s "$S3B" --arg r "$REL_V1PUB2" '{sample_id:$s,expected_release_id:$r}')"
check "重新受理返回 201" "$CODE" "201"
RB2=$(jq -r .ticket_id <<<"$BODY")
post /v1/samples "$(mkbody "$PID2" "$ST2" "$BID" "$A_DISK2")"
check "受理后再换样返回 201(S3B 退役)" "$CODE" "201"
S3C=$(jq -r .sample_id <<<"$BODY")
post "/v1/rollbacks/$RB2/apply" '{}'
check "切换返回 200(已受理工单仍用原采样 S3B)" "$CODE" "200"
check "previous_release_id == 准备时标识" "$(jq -r .previous_release_id <<<"$BODY")" "$REL_V1PUB2"
NEW_RID=$(jq -r .release_id <<<"$BODY")
[ "$NEW_RID" != "$REL_V1PUB2" ] && ok "切换后发布标识更新" || bad "切换后发布标识未更新"
check "发布文件内容 == 采样里的 v2" "$(sha_of "$ROOT/release/patrol")" "$(sha_of "$ROOT/patrol-v2")"
[ -x "$ROOT/release/patrol" ] && ok "发布文件带可执行位" || bad "发布文件不可执行"
CNT=$(ls "$ROOT/release"/.rollback-* 2>/dev/null | wc -l)
check "RB2 备件已切换, 仅剩 RB1 备件" "$CNT" "1"
kill -0 "$PATROL2" 2>/dev/null && ok "正在运行的巡检照常运行" || bad "运行中的巡检受影响"
post "/v1/rollbacks/$RB2/apply" '{}'
check "重复切换幂等返回 200" "$CODE" "200"
check "幂等返回同一发布标识" "$(jq -r .release_id <<<"$BODY")" "$NEW_RID"
post "/v1/rollbacks/$RB1/apply" '{}'
check "过期工单(RB1)切换仍 409" "$CODE" "409"

# ---------- T20: 回退成功后, 下次启动使用采样里的程序 ----------
say "T20 下次启动使用采样里的程序"
kill "$PATROL2" 2>/dev/null || true
for _ in $(seq 50); do kill -0 "$PATROL2" 2>/dev/null || break; sleep 0.1; done
"$ROOT/release/patrol" > "$ROOT/patrol3.log" 2>&1 &
PATROL3=$!; PIDS+=("$PATROL3")
for _ in $(seq 50); do grep -q '^IDENTITY ' "$ROOT/patrol3.log" 2>/dev/null && break; sleep 0.1; done
V3=$(ident_field "$ROOT/patrol3.log" .version)
check "下次启动运行的是采样里的 v2" "$V3" "2"
PID3=$(ident_field "$ROOT/patrol3.log" .pid)
ST3=$(ident_field "$ROOT/patrol3.log" .start_time)
A_DISK3=$(addr_of "$ROOT/patrol3.log" check_disk)
post /v1/samples "$(mkbody "$PID3" "$ST3" "$BID" "$A_DISK3")"
check "新进程采样返回 201" "$CODE" "201"
S4=$(jq -r .sample_id <<<"$BODY")
F=$(jq -r '.resolved[0].file' <<<"$BODY")
case "$F" in *patrol_v2.c) ok "新进程解析到 v2 源文件";; *) bad "新进程解析异常: $F";; esac

# ---------- T21: 准备失败返回原因, 已生效发布文件不变 ----------
say "T21 准备失败返回原因, 继续使用已生效的发布文件"
get /release/patrol
REL_CUR=$(jq -r .release_id <<<"$BODY")
rm -f "$ROOT/samples/$S4/elf"   # 模拟采样材料损坏
post /v1/rollbacks "$(jq -n -c --arg s "$S4" --arg r "$REL_CUR" '{sample_id:$s,expected_release_id:$r}')"
check "准备失败 -> 500" "$CODE" "500"
check "reason=prepare_failed" "$(jq -r .detail.reason <<<"$BODY")" "prepare_failed"
MSG=$(jq -r .detail.message <<<"$BODY")
[ -n "$MSG" ] && [ "$MSG" != null ] && ok "返回失败原因: ${MSG:0:70}" || bad "未返回失败原因"
check "已生效发布文件不变(仍 v2)" "$(sha_of "$ROOT/release/patrol")" "$(sha_of "$ROOT/patrol-v2")"
ls "$ROOT/release"/.rollback-*.tmp >/dev/null 2>&1 && bad "临时文件未清理" || ok "临时文件已清理"

# ---------- T22: 非发布路径启动的巡检采样 -> 回退拒绝 ----------
say "T22 只接受从发布路径启动的巡检程序采样"
"$ROOT/patrol-v1" > "$ROOT/patrol4.log" 2>&1 &
PATROL4=$!; PIDS+=("$PATROL4")
for _ in $(seq 50); do grep -q '^IDENTITY ' "$ROOT/patrol4.log" 2>/dev/null && break; sleep 0.1; done
PID4=$(ident_field "$ROOT/patrol4.log" .pid)
ST4=$(ident_field "$ROOT/patrol4.log" .start_time)
post /v1/samples "$(mkbody "$PID4" "$ST4" "$BID" "0x1")"
check "非发布路径进程采样返回 201" "$CODE" "201"
S5=$(jq -r .sample_id <<<"$BODY")
post /v1/rollbacks "$(jq -n -c --arg s "$S5" --arg r "$REL_CUR" '{sample_id:$s,expected_release_id:$r}')"
check "非发布路径采样 -> 422" "$CODE" "422"
check "reason=not_release_path" "$(jq -r .detail.reason <<<"$BODY")" "not_release_path"
kill "$PATROL4" 2>/dev/null || true

# ---------- T23: 采样号/工单号不存在 ----------
say "T23 采样号/工单号不存在"
post /v1/rollbacks "$(jq -n -c --arg s "$S1" --arg r "$REL_CUR" '{sample_id:$s,expected_release_id:$r}')"
check "退役采样号 -> 404" "$CODE" "404"
check "reason=sample_not_found" "$(jq -r .detail.reason <<<"$BODY")" "sample_not_found"
post /v1/rollbacks/rb_000000000000/apply '{}'
check "未知工单 -> 404" "$CODE" "404"
check "reason=rollback_not_found" "$(jq -r .detail.reason <<<"$BODY")" "rollback_not_found"

# ---------- T24: 发布文件缺失 ----------
say "T24 发布文件缺失 -> 查询 404"
mv "$ROOT/release/patrol" "$ROOT/release/patrol.bak"
get /release/patrol
check "发布文件缺失 -> 404" "$CODE" "404"
check "reason=release_not_found" "$(jq -r .detail.reason <<<"$BODY")" "release_not_found"
mv "$ROOT/release/patrol.bak" "$ROOT/release/patrol"

# ---------- 汇总 ----------
say "自测汇总"
if [ "$FAILS" -eq 0 ]; then
    echo "全部通过"
else
    echo "失败 $FAILS 项; API 日志:"
    tail -30 "$ROOT/api.log" || true
    exit 1
fi
