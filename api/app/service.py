"""采样与解析的编排逻辑。"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from time import time_ns

from . import procfs
from .elfutil import addr_to_vaddr, inspect_elf
from .procfs import SamplingError
from .store import Sample, SampleStore
from .symbolize import symbolize


def take_sample(store: SampleStore, pid: int, start_time: int, boot_id: str | None) -> Sample:
    """
    核验进程身份 -> 采样主程序映射与实际运行的 ELF -> 校验 PIE/调试信息
    -> 登记为当前采样。任一步失败(身份不符、进程中途退出、ELF 不支持)即采样失败,
    不影响现有采样。
    """
    procfs.verify_identity(pid, start_time, boot_id)
    exe_path = procfs.read_exe_path(pid)
    maps_text = procfs.read_maps_text(pid)
    mappings = procfs.parse_exe_mappings(maps_text, exe_path)
    if not mappings:
        raise SamplingError("no_mappings", f"no mappings of {exe_path} in /proc/{pid}/maps")

    sample_id = f"smpl_{uuid.uuid4().hex[:12]}"
    directory = store.new_sample_dir(sample_id)
    try:
        procfs.copy_running_elf(pid, directory / "elf")
        # 材料取齐后复核身份: 进程若在采样中途退出(或 PID 被复用)则判采样失败。
        actual = procfs.read_start_time(pid)
        if actual is None or actual != start_time:
            raise SamplingError(
                "process_exited", f"pid {pid} exited while sampling; materials discarded"
            )
        if boot_id is not None and boot_id != procfs.current_boot_id():
            raise SamplingError("process_exited", "boot_id changed while sampling")
        loads, _machine = inspect_elf(directory / "elf")
        (directory / "maps.txt").write_text(maps_text, encoding="utf-8")
        sample = Sample(
            id=sample_id,
            pid=pid,
            start_time=start_time,
            boot_id=boot_id,
            exe_path=exe_path,
            created_at=datetime.now(timezone.utc).isoformat(),
            seq=time_ns(),
            directory=directory,
            mappings=mappings,
            loads=loads,
        )
        store.install(sample)
        return sample
    except Exception:
        store.abandon(directory)
        raise


def resolve_addresses(sample: Sample, addresses: list[int]) -> dict:
    """按采样到的映射换算地址, 逐个解析函数与源码行; 无法解析的单独标明原因。"""
    resolved: list[dict] = []
    unresolved: list[dict] = []
    jobs: list[tuple[int, int]] = []  # (运行时地址, ELF 虚拟地址)
    for addr in addresses:
        vaddr = addr_to_vaddr(sample.mappings, sample.loads, addr)
        if vaddr is None:
            unresolved.append({"address": hex(addr), "reason": "not_in_main_program_mappings"})
        else:
            jobs.append((addr, vaddr))
    if jobs:
        symbols = symbolize(sample.elf_path, [v for _, v in jobs])
        for (addr, _vaddr), (func, file, line) in zip(jobs, symbols):
            if file is None:
                unresolved.append({"address": hex(addr), "reason": "no_debug_line"})
            else:
                resolved.append(
                    {"address": hex(addr), "function": func, "file": file, "line": line}
                )
    return {"resolved": resolved, "unresolved": unresolved}
