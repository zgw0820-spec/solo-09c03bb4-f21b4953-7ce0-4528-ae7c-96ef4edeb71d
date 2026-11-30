"""读取 /proc 下的进程材料: 身份核验、主程序映射、运行中的 ELF。"""
from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path


class SamplingError(Exception):
    """采样失败: 进程身份不符, 或材料未取齐进程已退出。"""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason}: {detail}" if detail else reason)


@dataclass(frozen=True)
class Mapping:
    start: int
    end: int
    offset: int
    perms: str
    path: str

    def as_dict(self) -> dict:
        return {
            "start": hex(self.start),
            "end": hex(self.end),
            "offset": hex(self.offset),
            "perms": self.perms,
            "path": self.path,
        }


def current_boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()


def read_start_time(pid: int) -> int | None:
    """/proc/<pid>/stat 第 22 字段(进程启动时间, jiffies); 进程不存在返回 None。"""
    try:
        data = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
    except (FileNotFoundError, ProcessLookupError):
        return None
    except PermissionError as exc:
        raise SamplingError("stat_unreadable", f"cannot read /proc/{pid}/stat: {exc}")
    rparen = data.rfind(")")  # comm 可含空格/括号, 以最后一个 ')' 定位
    if rparen < 0:
        return None
    fields = data[rparen + 2 :].split()
    # fields[0] 是第 3 字段(state), 第 22 字段(starttime)即下标 19
    if len(fields) <= 19:
        return None
    try:
        return int(fields[19])
    except ValueError:
        return None


def verify_identity(pid: int, start_time: int, boot_id: str | None) -> None:
    """按 (boot_id, start_time) 核验进程身份, 防止 PID 复用导致采错进程。"""
    if boot_id is not None and boot_id != current_boot_id():
        raise SamplingError("identity_mismatch", "boot_id does not match the current boot")
    actual = read_start_time(pid)
    if actual is None:
        raise SamplingError("process_not_found", f"pid {pid} not found")
    if actual != start_time:
        raise SamplingError(
            "identity_mismatch",
            f"pid {pid} has start_time {actual}, client supplied {start_time} (pid reused?)",
        )


def read_exe_path(pid: int) -> str:
    """进程主程序路径; 文件被替换/删除时内核会带 ' (deleted)' 后缀。"""
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except FileNotFoundError:
        raise SamplingError("process_not_found", f"pid {pid} not found")
    except PermissionError as exc:
        raise SamplingError("exe_unreadable", f"cannot read /proc/{pid}/exe: {exc}")


def read_maps_text(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/maps").read_text(encoding="ascii", errors="replace")
    except FileNotFoundError:
        raise SamplingError("process_not_found", f"pid {pid} not found")
    except PermissionError as exc:
        raise SamplingError("maps_unreadable", f"cannot read /proc/{pid}/maps: {exc}")


def parse_exe_mappings(maps_text: str, exe_path: str) -> list[Mapping]:
    """从 maps 文本中挑出主程序(exe_path)的全部映射段。"""
    out: list[Mapping] = []
    for line in maps_text.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 6:
            continue
        lo_s, hi_s = parts[0].split("-", 1)
        path = parts[5]
        if path != exe_path:
            continue
        out.append(
            Mapping(
                start=int(lo_s, 16),
                end=int(hi_s, 16),
                offset=int(parts[2], 16),
                perms=parts[1],
                path=path,
            )
        )
    return out


def copy_running_elf(pid: int, dest: Path) -> None:
    """
    复制进程实际运行的 ELF。
    经 /proc/<pid>/exe 读取的是进程启动时打开的 inode, 发布目录同路径换版后
    仍取到进程实际运行的旧版本, 而不是磁盘上的新文件。
    """
    try:
        with open(f"/proc/{pid}/exe", "rb") as src, open(dest, "wb") as dst:
            shutil.copyfileobj(src, dst, 1024 * 1024)
    except FileNotFoundError:
        raise SamplingError("process_not_found", f"pid {pid} exited before its ELF could be copied")
    except PermissionError as exc:
        raise SamplingError("exe_unreadable", f"cannot copy /proc/{pid}/exe: {exc}")
