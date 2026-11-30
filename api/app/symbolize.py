"""调用 addr2line 把 ELF 虚拟地址批量符号化为 函数 + 源码行。"""
from __future__ import annotations

import subprocess
from pathlib import Path


class SymbolizeError(Exception):
    pass


def _parse_location(loc: str) -> tuple[str | None, int | None]:
    loc = loc.split(" (discriminator", 1)[0].strip()
    if not loc or loc.startswith("??"):
        return None, None
    file, _, line_s = loc.rpartition(":")
    try:
        line = int(line_s)
    except ValueError:
        return None, None
    if line <= 0 or not file:
        return None, None
    return file, line


def symbolize(
    elf_path: Path, vaddrs: list[int], timeout: float = 120.0
) -> list[tuple[str | None, str | None, int | None]]:
    """
    对每个输入的 ELF 虚拟地址返回 (function, file, line);
    无法解析的地址返回 (None, None, None)。地址经 stdin 传入, 不受 ARG_MAX 限制。
    """
    if not vaddrs:
        return []
    input_data = "".join(f"{v:#x}\n" for v in vaddrs)
    try:
        proc = subprocess.run(
            ["addr2line", "-f", "-C", "-e", str(elf_path)],
            input=input_data,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        raise SymbolizeError("addr2line not found in PATH")
    except subprocess.TimeoutExpired:
        raise SymbolizeError(f"addr2line timed out after {timeout}s")
    if proc.returncode != 0:
        raise SymbolizeError(f"addr2line exited {proc.returncode}: {proc.stderr.strip()[:200]}")
    lines = proc.stdout.splitlines()
    if len(lines) != 2 * len(vaddrs):
        raise SymbolizeError(
            f"addr2line returned {len(lines)} output lines for {len(vaddrs)} addresses"
        )
    out: list[tuple[str | None, str | None, int | None]] = []
    for i in range(len(vaddrs)):
        func = lines[2 * i].strip()
        file, line = _parse_location(lines[2 * i + 1])
        out.append((func if func and func != "??" else None, file, line))
    return out
