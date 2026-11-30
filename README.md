# Linux 诊断 API:PIE 主程序地址 → 函数/源码行 + 巡检发版回退

发布目录换版后,旧巡检进程报出的指令地址仍要定位到**旧版源码**。本服务用 FastAPI
实现:提交 PID、进程启动标识和一批地址,服务采样目标进程**主程序的映射**与**实际运行
的 ELF**(经 `/proc/<pid>/exe`,同路径换版后仍取旧版),按采样映射把运行时地址换算成
ELF 虚拟地址,再用 `addr2line` 逐个解析函数与源码行;无法解析的地址单独标明原因。

只处理**带调试信息的 PIE 主程序**(ET_DYN 且有 `.debug_info`),其余形态采样即失败。

此外提供**巡检程序的发版回退**:值班员先查 `GET /release/patrol` 的发布标识,再带
标识与当前采样号受理回退(准备备件),最后切换——切换时发布标识已变(即使重发的是
相同内容)返回 409;准备/切换都只动备件临时文件,已生效的发布文件保持可用。

## 快速开始

```bash
docker compose up -d --build     # patrol(v1) + api(8080->8000)
bash examples/demo.sh            # 诊断演示: 采样/换版/退出复查/只留最近采样
bash examples/rollback-demo.sh   # 回退演示: 查标识/受理/发版冲突 409/切换成功
```

无 docker 的环境可跑宿主机端到端自测(见下文"自测")。

## API

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/v1/samples` | 核验进程身份并采样(映射+运行中 ELF),解析随附地址,返回采样号 |
| POST | `/v1/samples/{sample_id}/resolve` | 凭采样号复查更多地址,进程退出后仍可用 |
| GET  | `/v1/samples/current` | 当前(最近一次成功)采样的元信息 |
| GET  | `/release/patrol` | 发布目录中巡检程序的发布标识与内容摘要 |
| POST | `/v1/rollbacks` | 带发布标识 + 当前采样号受理回退(准备备件),返回工单号 |
| POST | `/v1/rollbacks/{ticket_id}/apply` | 切换回退:标识未变才原子覆盖发布文件 |
| GET  | `/healthz` | 健康检查 |

`POST /v1/samples` 请求体:

```json
{
  "pid": 484,
  "start_time": 213514485,
  "boot_id": "650703a7-d3a8-4c93-be52-b7812172dfdc",
  "addresses": ["0x5e701cba23a0", "0x5e701cba23b0", "0x762dbfbed5b0"]
}
```

- `start_time`:`/proc/<pid>/stat` 第 22 字段(jiffies);`boot_id`:
  `/proc/sys/kernel/random/boot_id`(可选,建议带上)。两者构成进程启动标识,
  防止 PID 复用采错进程。巡检程序启动时会打印可直接使用的 `IDENTITY {...}` 行。
- `addresses`:十六进制字符串或整数,单次上限 `MAX_ADDRESSES`(默认 200000)。

真实响应(发布目录已是 v2,进程仍跑 v1;注意 `exe_path` 带 `(deleted)`):

```json
{
  "sample_id": "smpl_a452308944b6",
  "pid": 484,
  "start_time": 213514485,
  "exe_path": "/tmp/diag-doc.SFa0Gp/release/patrol (deleted)",
  "created_at": "2026-11-30T01:46:31.904306+00:00",
  "resolved": [
    {"address": "0x5e701cba23a0", "function": "check_disk",
     "file": "/workspace/patrol/src/patrol_v1.c", "line": 11},
    {"address": "0x5e701cba23b0", "function": "check_memory",
     "file": "/workspace/patrol/src/patrol_v1.c", "line": 16}
  ],
  "unresolved": [
    {"address": "0x762dbfbed5b0", "reason": "not_in_main_program_mappings"}
  ]
}
```

错误(采样失败)统一为 `{"detail": {"reason": ..., "message": ...}}`:

| HTTP | reason | 含义 |
|---|---|---|
| 404 | `process_not_found` | 进程不存在(或采样前已退出) |
| 409 | `identity_mismatch` | 进程身份不符(start_time/boot_id 不匹配,PID 可能被复用) |
| 409 | `process_exited` | 材料未取齐进程已退出,采样失败 |
| 409 | `exe_unreadable`/`maps_unreadable`/`stat_unreadable`/`no_mappings` | 材料读取失败 |
| 422 | `not_pie` / `no_debug_info` | 主程序非 PIE / 无调试信息,不支持 |
| 422 | `bad_address` / `too_many_addresses` | 请求参数非法 |
| 404 | `sample_not_found` | 采样号已退役(只保留最近一次成功采样) |

## 发版标识与回退

**发布标识**:`GET /release/patrol` 返回 `release_id`(由发布文件的
dev/inode/ctime/mtime/size 派生)与 `content_sha256`(内容摘要)。发布目录每次原子
换版都会产生新 inode,因此**即使重发内容完全相同,发布标识也会变**——这是切换时判 409
的依据;`content_sha256` 供值班员对照内容本身是否变化。

**回退流程**(两阶段,见 `examples/rollback-demo.sh`):

```bash
# 1. 值班员查询发布标识
curl -s $API/release/patrol
#   {"path":"/release/patrol","release_id":"rel_…","content_sha256":"…",...}

# 2. 带发布标识 + 当前采样号受理回退(准备备件; 期间换样、正常发版都可继续)
curl -s -X POST $API/v1/rollbacks -H 'Content-Type: application/json' \
     -d '{"sample_id":"smpl_…","expected_release_id":"rel_…"}'
#   201 {"ticket_id":"rb_…", ...}

# 3. 切换: 发布标识与受理时一致才原子覆盖 /release/patrol; 已变则 409
curl -s -X POST $API/v1/rollbacks/rb_…/apply -H 'Content-Type: application/json' -d '{}'
#   200 {"previous_release_id":"rel_…","release_id":"rel_…","content_sha256":"…", ...}
```

- 只接受**从发布路径启动的巡检程序**的采样(`exe_path` 去掉 ` (deleted)` 后须等于
  `RELEASE_DIR/RELEASE_EXE`),否则 422 `not_release_path`。
- 备件是采样 ELF 的**副本**(发布目录下的 `.rollback-*` 隐藏文件,fsync + 校验 +
  chmod 0755),已受理工单在采样退役后仍用原采样切换。
- 切换与正常发版同级原子性:同目录 `rename` 一次覆盖为**完整的可执行文件**;
  正在运行的巡检继续跑旧 inode,下次启动才使用采样里的程序。
- 重复切换同一工单幂等返回首次结果;切换成功后,其余未切换工单因标识不再匹配
  只会得到 409。

回退相关错误(格式同采样错误):

| HTTP | reason | 含义 |
|---|---|---|
| 404 | `release_not_found` | 发布文件不存在(或查询了未管理的名字) |
| 404 | `sample_not_found` | 采样号已退役/不存在 |
| 404 | `rollback_not_found` | 工单号不存在(工单不跨 API 重启) |
| 422 | `not_release_path` | 采样不是从发布路径启动的巡检程序 |
| 409 | `release_changed` | 受理/切换时发布标识已变(含同内容重发) |
| 500 | `prepare_failed` | 备件准备失败(消息含 OS 原因),已生效发布文件不动 |
| 500 | `prepared_missing`/`not_an_executable`/`apply_failed` | 切换前备件缺失/损坏或改名失败,已生效发布文件不动 |

## 需求与实现对应

| 需求 | 实现 |
|---|---|
| 采样主程序映射与实际运行的 ELF | `api/app/procfs.py`:读 `/proc/<pid>/maps`;经 `/proc/<pid>/exe` 复制 ELF(换版后仍取旧 inode) |
| 只处理带调试信息的 PIE 主程序 | `api/app/elfutil.py:inspect_elf`:校验 `ET_DYN` + `.debug_info`,否则 422 |
| 按采样映射换算地址 | `api/app/elfutil.py:addr_to_vaddr`:映射→文件偏移→PT_LOAD→ELF 虚拟地址 |
| 逐个返回函数和源码行 | `api/app/symbolize.py`:批量 `addr2line -f -C`(stdin 传址,不受 ARG_MAX 限制) |
| 无法解析的地址单独标明 | `unresolved[]`:`not_in_main_program_mappings`(如 libc/堆栈)、`no_debug_line` |
| 同路径换版仍按运行版本解析 | 采样自 `/proc/<pid>/exe` 的旧 inode;自测 T1 验证 |
| 身份不符/未取齐便退出 → 采样失败 | `service.take_sample`:采样前后两次核验 (boot_id, start_time);失败清理半成品,不动现有采样 |
| 凭采样号在进程退出后复查 | `POST /v1/samples/{id}/resolve` 只依赖落盘材料;自测 T8 |
| 只留最近一次成功采样 | `store.SampleStore`:新采样安装即退役旧采样并清理;自测 T11 |
| 换样时已开始的解析继续用原采样 | 采样对象引用计数,退役采样待引用归零才删除;自测 T12 |
| Docker Compose 启动 | `docker-compose.yml`(patrol + api,共享 PID 命名空间与发布目录) |
| 两版巡检程序 | `patrol/src/patrol_v1.c` / `patrol_v2.c`(v2 新增函数并错开行号) |
| 查发布标识再发起回退 | `api/app/release.py`:`GET /release/patrol` → `POST /v1/rollbacks` → `POST .../apply`;自测 T14–T19 |
| 只接受从该路径启动的巡检程序采样 | `ReleaseManager.prepare_rollback`:采样 `exe_path` 去 ` (deleted)` 后须等于发布路径,否则 422;自测 T22 |
| 准备期间换样/发版可继续,已受理回退仍用原采样 | 备件是采样 ELF 的副本,准备不加锁;自测 T17/T19(受理后换样、原采样退役,切换仍成功) |
| 标识已变(含同内容重发)切换 409 | `release_id` 由 inode/ctime/mtime 等派生,重发必变;自测 T16/T18 |
| 准备失败返回原因,继续用已生效发布文件 | 备件先写临时文件,失败清理且不动发布文件,500 消息含 OS 原因;自测 T21 |
| 正常发版沿用现有脚本 | `patrol/swap-to-v2.sh` 未改动(cp + mv 原子替换) |
| 发版/回退都一次切换到完整可执行文件 | 均为同目录原子 rename;回退备件经 fsync + ELF 校验 + chmod 0755;自测 T19 |
| 回退后下次启动用采样程序,运行中的照常 | rename 不影响旧 inode;entrypoint 直接 exec 发布文件;自测 T19/T20 |
| API 示例 | `examples/demo.sh`(诊断)、`examples/rollback-demo.sh`(回退与发版冲突) |

采样持久化在 `SAMPLES_DIR`(默认 `/data/samples`,compose 中为命名卷),API 重启后
恢复最近一次成功采样,其余残留目录一律清理(自测 T13)。

## 目录结构

```
api/            FastAPI 服务(Dockerfile + app/{main,procfs,elfutil,store,symbolize,service,release}.py)
patrol/         两版巡检程序(Dockerfile 多阶段构建 v1/v2,entrypoint + 换版脚本)
examples/demo.sh            compose 部署下的诊断 API 示例
examples/rollback-demo.sh   compose 部署下的回退/发版冲突示例
tests/selftest.sh           宿主机端到端自测(不依赖 docker)
docker-compose.yml
```

## 自测

```bash
PYTHON=/path/to/python bash tests/selftest.sh   # 需 gcc/addr2line/curl/jq 及 fastapi、uvicorn、pyelftools
```

覆盖:构建检查;换版后 `/proc/<pid>/exe` 指向旧 inode;换版后采样仍解析到 v1 源文件与
v1 行号(且不会落进 v2 行号区间);libc/非法地址单独标明;身份不符 409;非 PIE /
无调试信息 422;非法地址 422;进程退出后凭采样号复查;退出后再采样 404;v2 进程解析到
v2 源码与 v2 行号;旧采样号退役且目录清理;换样并发时进行中的 30 万地址大解析继续用
原采样完成;API 重启后采样仍可复查。回退部分:发布标识查询与稳定性、未知发布名 404;
正常发版后标识变更;陈旧标识受理 409;受理后换样/发版照常且原采样退役;同内容重发
标识仍变、切换 409 且发布文件不动;重新受理后切换成功(内容==采样程序、带可执行位、
备件无残留、重复切换幂等、过期工单仍 409);下次启动运行采样里的程序;准备失败 500
返回原因且发布文件不变、临时文件清理;非发布路径采样 422;退役采样号/未知工单 404;
发布文件缺失 404。

### 实测结果(本机,Linux x86-64,gcc 12 + Python 3.11)

`tests/selftest.sh` 全部通过(T0–T24),回退部分关键输出:

```
== T14 查询发布标识 GET /release/patrol ==
  PASS 发布标识 rel_6687b388592b0cc0 / 内容哈希 == patrol-v2 / 未再发版时标识稳定
== T16 带陈旧发布标识受理回退 -> 409 ==
  PASS 陈旧标识 -> 409 / reason=release_changed
== T17 受理回退(准备备件); 准备后换样照常, 原采样退役 ==
  PASS 受理回退返回 201 / 备件已落发布目录 / 准备后换样 201 / 原采样退役 404
== T18 冲突: 重新发布相同内容 -> 发布标识变 -> 切换 409 ==
  PASS 同内容重发, 发布标识仍变 / 内容哈希不变 / 切换 409 / 已生效发布文件不变
== T19 重新受理并切换 ==
  PASS 切换 200(工单仍用已退役的原采样) / 发布文件内容 == 采样里的 v2 / 带可执行位
  PASS 正在运行的巡检照常 / 重复切换幂等 200 / 过期工单仍 409
== T20 下次启动使用采样里的程序 ==
  PASS 下次启动运行的是采样里的 v2 / 新进程解析到 v2 源文件
== T21 准备失败返回原因 ==
  PASS 500 prepare_failed(消息含 Errno 原因) / 已生效发布文件不变 / 临时文件已清理
== 自测汇总 ==  全部通过
```

`docker-compose.yml` 通过 YAML 与关键字段校验;patrol 的 gcc 构建命令与 api 的
uvicorn 启动命令同 Dockerfile 中完全一致,已在宿主机等效验证。

## 限制与未完成项

- 本机无 docker,**compose 未实际启动验证**;已做静态校验,且镜像内的编译/启动命令
  均在宿主机等效跑通。`pid: service:patrol` 下 patrol 容器重启后需
  `docker compose restart api` 重新挂载 PID 命名空间(`examples/demo.sh` 第 8 步已含)。
- 回退工单只存于内存,**API 重启后工单丢失**(启动时会清理发布目录下残留的
  `.rollback-*` 备件);已切换成功的回退不受影响。
- 发布标识由文件元信息(inode/ctime/mtime 等)派生,不持久化:同一文件未重新发布时
  标识稳定,重新发布(含同内容)即变;它不标识"内容",内容对照请用 `content_sha256`。
- 回退以"当前采样"为源,而服务只保留最近一次成功采样——想回退到的版本必须先在
  该版本运行时完成采样;历史版本的采样不保留。
- 只认内嵌 `.debug_info`;分离调试信息(`.gnu_debuglink` 外部 dbg 文件、debuginfod)
  未支持,按 `no_debug_info` 拒绝。
- 只解析主程序地址;共享库地址标 `not_in_main_program_mappings`,不做库级符号化。
- `addr2line` 未加 `-i`,内联函数只报最外层位置。
- 采样"取材料"窗口内进程退出的竞态靠事后复核身份发现,无法完全消除(内核不提供
  事务化采样);复核失败即报错并丢弃材料。
- 单实例设计:采样存于本地卷,多副本部署不共享"当前采样"与回退工单;uvicorn 需单 worker。
- 未做鉴权与限流,请部署在受信网络;读取他进程 `/proc/<pid>/exe` 需要
  `SYS_PTRACE` 能力(compose 已配置)。回退会改写发布目录,务必只暴露给值班系统。
