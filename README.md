# Linux 诊断 API:PIE 主程序地址 → 函数/源码行

发布目录换版后,旧巡检进程报出的指令地址仍要定位到**旧版源码**。本服务用 FastAPI
实现:提交 PID、进程启动标识和一批地址,服务采样目标进程**主程序的映射**与**实际运行
的 ELF**(经 `/proc/<pid>/exe`,同路径换版后仍取旧版),按采样映射把运行时地址换算成
ELF 虚拟地址,再用 `addr2line` 逐个解析函数与源码行;无法解析的地址单独标明原因。

只处理**带调试信息的 PIE 主程序**(ET_DYN 且有 `.debug_info`),其余形态采样即失败。

## 快速开始

```bash
docker compose up -d --build     # patrol(v1) + api(8080->8000)
bash examples/demo.sh            # 完整演示: 采样/换版/退出复查/只留最近采样
```

无 docker 的环境可跑宿主机端到端自测(见下文"自测")。

## API

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/v1/samples` | 核验进程身份并采样(映射+运行中 ELF),解析随附地址,返回采样号 |
| POST | `/v1/samples/{sample_id}/resolve` | 凭采样号复查更多地址,进程退出后仍可用 |
| GET  | `/v1/samples/current` | 当前(最近一次成功)采样的元信息 |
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
| Docker Compose 启动 | `docker-compose.yml`(patrol + api,共享 PID 命名空间) |
| 两版巡检程序 | `patrol/src/patrol_v1.c` / `patrol_v2.c`(v2 新增函数并错开行号) |
| API 示例 | `examples/demo.sh` |

采样持久化在 `SAMPLES_DIR`(默认 `/data/samples`,compose 中为命名卷),API 重启后
恢复最近一次成功采样,其余残留目录一律清理(自测 T13)。

## 目录结构

```
api/            FastAPI 服务(Dockerfile + app/{main,procfs,elfutil,store,symbolize,service}.py)
patrol/         两版巡检程序(Dockerfile 多阶段构建 v1/v2,entrypoint + 换版脚本)
examples/demo.sh    compose 部署下的完整 API 示例
tests/selftest.sh   宿主机端到端自测(不依赖 docker)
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
原采样完成;API 重启后采样仍可复查。

### 实测结果(本机,Linux x86-64,gcc 12 + Python 3.11)

`tests/selftest.sh` 全部通过,关键输出:

```
== T1 发布目录已换版, 采样运行中的 v1 并解析地址 ==
  PASS 采样+解析返回 201
  PASS 采样自运行中的旧版 ELF(exe_path 带 deleted)
  PASS check_disk 定位到 v1 源文件
  PASS check_disk 行号 11 落在 v1 范围[10,16]
  PASS 未误用磁盘上的 v2 解析
== T8 进程退出后凭采样号复查 ==
  PASS 退出后复查返回 200 / 退出后仍定位到 v1 源文件
== T10 换版后的 v2 进程 -> 解析到 v2 源码 ==
  PASS check_disk 行号 27 落在 v2 范围[26,32]
  PASS v2 新增函数 check_network 已解析
== T12 换样并发: 进行中的解析继续用原采样 ==
  PASS 后台大解析完成返回 200(继续用原采样)
  PASS S2 目录已在引用归零后清理
== T13 API 重启后凭采样号复查 ==
  PASS 重启后 current 仍为 S3 / 重启后解析结果正确
== 自测汇总 ==  全部通过
```

`docker-compose.yml` 通过 YAML 与关键字段校验;patrol 的 gcc 构建命令与 api 的
uvicorn 启动命令同 Dockerfile 中完全一致,已在宿主机等效验证。

## 限制与未完成项

- 本机无 docker,**compose 未实际启动验证**;已做静态校验,且镜像内的编译/启动命令
  均在宿主机等效跑通。`pid: service:patrol` 下 patrol 容器重启后需
  `docker compose restart api` 重新挂载 PID 命名空间(`examples/demo.sh` 第 8 步已含)。
- 只认内嵌 `.debug_info`;分离调试信息(`.gnu_debuglink` 外部 dbg 文件、debuginfod)
  未支持,按 `no_debug_info` 拒绝。
- 只解析主程序地址;共享库地址标 `not_in_main_program_mappings`,不做库级符号化。
- `addr2line` 未加 `-i`,内联函数只报最外层位置。
- 采样"取材料"窗口内进程退出的竞态靠事后复核身份发现,无法完全消除(内核不提供
  事务化采样);复核失败即报错并丢弃材料。
- 单实例设计:采样存于本地卷,多副本部署不共享"当前采样";uvicorn 需单 worker。
- 未做鉴权与限流,请部署在受信网络;读取他进程 `/proc/<pid>/exe` 需要
  `SYS_PTRACE` 能力(compose 已配置)。
