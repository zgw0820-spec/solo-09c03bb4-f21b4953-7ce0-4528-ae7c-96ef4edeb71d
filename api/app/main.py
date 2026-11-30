"""
Linux 诊断 API。

对"带调试信息的 PIE 主程序"做指令地址 -> 函数/源码行 的定位:
  POST /v1/samples                  提交 pid + 进程启动标识 + 一批地址,
                                    采样主程序映射与实际运行的 ELF 并解析地址;
  POST /v1/samples/{id}/resolve     凭采样号复查更多地址(进程退出后仍可);
  GET  /v1/samples/current          查看当前(最近一次成功)采样;
  GET  /release/patrol              查询发布目录中巡检程序的发布标识;
  POST /v1/rollbacks                带发布标识 + 当前采样号受理回退(准备备件);
  POST /v1/rollbacks/{id}/apply     切换回退(标识已变则 409, 已生效发布不动);
  GET  /healthz                     健康检查。

只保留最近一次成功采样; 换样时已经开始的解析继续使用原采样。
回退只接受从发布路径(RELEASE_DIR/RELEASE_EXE)启动的巡检程序的采样。
"""
from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import service
from .elfutil import UnsupportedElfError
from .procfs import SamplingError
from .release import ReleaseError, ReleaseManager
from .store import SampleStore
from .symbolize import SymbolizeError

SAMPLES_DIR = Path(os.environ.get("SAMPLES_DIR", "/data/samples"))
MAX_ADDRESSES = int(os.environ.get("MAX_ADDRESSES", "200000"))
RELEASE_DIR = Path(os.environ.get("RELEASE_DIR", "/release"))
RELEASE_EXE = os.environ.get("RELEASE_EXE", "patrol")

store = SampleStore(SAMPLES_DIR)
release_mgr = ReleaseManager(RELEASE_DIR, RELEASE_EXE)

app = FastAPI(title="linux-diagnostic-api", version="1.0.0")


class CreateSampleRequest(BaseModel):
    pid: int = Field(ge=1, description="目标进程 PID")
    start_time: int = Field(ge=0, description="进程启动标识: /proc/<pid>/stat 第 22 字段")
    boot_id: str | None = Field(default=None, description="进程启动标识: /proc/sys/kernel/random/boot_id")
    addresses: list[int | str] = Field(default_factory=list, description="指令地址, 十六进制字符串或整数")


class ResolveRequest(BaseModel):
    addresses: list[int | str] = Field(default_factory=list)


class PrepareRollbackRequest(BaseModel):
    sample_id: str = Field(description="当前采样号(须为从发布路径启动的巡检程序的采样)")
    expected_release_id: str = Field(description="值班员查到的发布标识(GET /release/patrol)")


class ApplyRollbackRequest(BaseModel):
    expected_release_id: str | None = Field(
        default=None, description="可选; 若带上则必须与准备时登记的发布标识一致"
    )


_SAMPLING_HTTP_STATUS = {
    "process_not_found": 404,
    "identity_mismatch": 409,
    "process_exited": 409,
    "exe_unreadable": 409,
    "maps_unreadable": 409,
    "stat_unreadable": 409,
    "no_mappings": 409,
}

_RELEASE_HTTP_STATUS = {
    "release_not_found": 404,
    "sample_not_found": 404,
    "rollback_not_found": 404,
    "not_release_path": 422,
    "release_changed": 409,
    "not_an_executable": 500,
    "prepared_missing": 500,
    "prepare_failed": 500,
    "apply_failed": 500,
}


@app.exception_handler(SamplingError)
async def sampling_error_handler(_: Request, exc: SamplingError) -> JSONResponse:
    status = _SAMPLING_HTTP_STATUS.get(exc.reason, 409)
    return JSONResponse(
        status_code=status, content={"detail": {"reason": exc.reason, "message": exc.detail}}
    )


@app.exception_handler(UnsupportedElfError)
async def unsupported_elf_handler(_: Request, exc: UnsupportedElfError) -> JSONResponse:
    return JSONResponse(
        status_code=422, content={"detail": {"reason": exc.reason, "message": exc.detail}}
    )


@app.exception_handler(SymbolizeError)
async def symbolize_error_handler(_: Request, exc: SymbolizeError) -> JSONResponse:
    return JSONResponse(
        status_code=500,
        content={"detail": {"reason": "symbolize_failed", "message": str(exc)}},
    )


@app.exception_handler(ReleaseError)
async def release_error_handler(_: Request, exc: ReleaseError) -> JSONResponse:
    status = _RELEASE_HTTP_STATUS.get(exc.reason, 500)
    return JSONResponse(
        status_code=status, content={"detail": {"reason": exc.reason, "message": exc.detail}}
    )


def _parse_addresses(raw: list[int | str]) -> list[int]:
    if len(raw) > MAX_ADDRESSES:
        raise HTTPException(
            status_code=422,
            detail={
                "reason": "too_many_addresses",
                "message": f"at most {MAX_ADDRESSES} addresses per request",
            },
        )
    out: list[int] = []
    for value in raw:
        if isinstance(value, bool):
            raise HTTPException(
                status_code=422,
                detail={"reason": "bad_address", "message": f"invalid address {value!r}"},
            )
        if isinstance(value, int):
            addr = value
        else:
            try:
                addr = int(value, 0)
            except ValueError:
                raise HTTPException(
                    status_code=422,
                    detail={"reason": "bad_address", "message": f"cannot parse address {value!r}"},
                )
        if not 0 < addr < (1 << 64):
            raise HTTPException(
                status_code=422,
                detail={"reason": "bad_address", "message": f"address out of range: {value!r}"},
            )
        out.append(addr)
    return out


@app.get("/healthz")
def healthz() -> dict:
    return {"ok": True}


@app.post("/v1/samples", status_code=201)
def create_sample(req: CreateSampleRequest) -> dict:
    """采样目标进程(身份不符/材料未取齐/ELF 不支持则失败), 并解析随附地址。"""
    addresses = _parse_addresses(req.addresses)
    sample = service.take_sample(store, req.pid, req.start_time, req.boot_id)
    try:
        result = service.resolve_addresses(sample, addresses)
    finally:
        store.release(sample)
    return {
        "sample_id": sample.id,
        "pid": sample.pid,
        "start_time": sample.start_time,
        "exe_path": sample.exe_path,
        "created_at": sample.created_at,
        **result,
    }


@app.get("/v1/samples/current")
def current_sample() -> dict:
    """当前(最近一次成功)采样的元信息。"""
    sample = store.acquire_current()
    if sample is None:
        raise HTTPException(
            status_code=404,
            detail={"reason": "no_sample", "message": "no successful sample yet"},
        )
    try:
        return sample.meta()
    finally:
        store.release(sample)


@app.post("/v1/samples/{sample_id}/resolve")
def resolve_sample(sample_id: str, req: ResolveRequest) -> dict:
    """凭采样号复查更多地址; 只依赖采样材料, 进程退出后仍可用。"""
    addresses = _parse_addresses(req.addresses)
    sample = store.acquire(sample_id)
    if sample is None:
        raise HTTPException(
            status_code=404,
            detail={
                "reason": "sample_not_found",
                "message": "sample retired or never existed; only the latest successful sample is kept",
            },
        )
    try:
        return {"sample_id": sample.id, **service.resolve_addresses(sample, addresses)}
    finally:
        store.release(sample)


@app.get("/release/{name}")
def get_release(name: str) -> dict:
    """发布目录中巡检程序的发布标识; 每次原子换版(含同内容重发)标识都会变。"""
    return release_mgr.current_release(name)


@app.post("/v1/rollbacks", status_code=201)
def prepare_rollback(req: PrepareRollbackRequest) -> dict:
    """
    受理回退: 带查到的发布标识与当前采样号, 把采样到的 ELF 备进发布目录。
    准备期间换样与正常发版都不受影响; 准备失败返回原因, 已生效发布文件不动。
    """
    ticket = release_mgr.prepare_rollback(store, req.sample_id, req.expected_release_id)
    return {
        "ticket_id": ticket.id,
        "sample_id": ticket.sample_id,
        "sample_exe_path": ticket.sample_exe_path,
        "expected_release_id": ticket.expected_release_id,
        "created_at": ticket.created_at,
    }


@app.post("/v1/rollbacks/{ticket_id}/apply")
def apply_rollback(ticket_id: str, req: ApplyRollbackRequest | None = None) -> dict:
    """
    切换回退: 发布标识与准备时一致才原子覆盖 /release/patrol(一次切换到完整的
    可执行文件); 标识已变(含同内容重发)返回 409。正在运行的巡检照常运行,
    下次启动使用采样里的程序。
    """
    return release_mgr.apply_rollback(ticket_id, req.expected_release_id if req else None)
