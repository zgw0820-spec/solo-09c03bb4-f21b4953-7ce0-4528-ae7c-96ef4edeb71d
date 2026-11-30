"""ELF 校验与运行时地址换算(仅支持带调试信息的 PIE 主程序)。"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from elftools.elf.elffile import ELFFile

from .procfs import Mapping


class UnsupportedElfError(Exception):
    """主程序不是可处理的形态(非 PIE / 无调试信息)。"""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason}: {detail}" if detail else reason)


@dataclass(frozen=True)
class LoadSegment:
    offset: int
    vaddr: int
    filesz: int


def inspect_elf(elf_path: Path) -> tuple[list[LoadSegment], str]:
    """校验 PIE + 调试信息, 返回 (PT_LOAD 段列表, 架构名)。"""
    try:
        f = open(elf_path, "rb")
    except OSError as exc:
        raise UnsupportedElfError("elf_unreadable", str(exc))
    with f:
        try:
            elf = ELFFile(f)
        except Exception as exc:  # ELFError 等
            raise UnsupportedElfError("not_an_elf", str(exc))
        e_type = elf["e_type"]
        if e_type != "ET_DYN":
            raise UnsupportedElfError(
                "not_pie", f"main program is {e_type}; only PIE (ET_DYN) is supported"
            )
        if elf.get_section_by_name(".debug_info") is None:
            raise UnsupportedElfError(
                "no_debug_info", "no .debug_info section (stripped or split debug info)"
            )
        loads = [
            LoadSegment(int(seg["p_offset"]), int(seg["p_vaddr"]), int(seg["p_filesz"]))
            for seg in elf.iter_segments()
            if seg["p_type"] == "PT_LOAD"
        ]
        if not loads:
            raise UnsupportedElfError("not_pie", "no PT_LOAD segments")
        return loads, elf.get_machine_arch()


def addr_to_vaddr(
    mappings: Sequence[Mapping], loads: Sequence[LoadSegment], addr: int
) -> int | None:
    """
    运行时地址 -> ELF 虚拟地址:
    先在采样到的主程序映射中定位所在段, 换算出文件偏移,
    再按 PT_LOAD 段换算成 ELF 虚拟地址(addr2line 可直接使用)。
    地址不在主程序映射内(如 libc/堆栈)返回 None。
    """
    for m in mappings:
        if m.start <= addr < m.end:
            file_off = addr - m.start + m.offset
            for seg in loads:
                if seg.offset <= file_off < seg.offset + seg.filesz:
                    return seg.vaddr + (file_off - seg.offset)
            return None
    return None
