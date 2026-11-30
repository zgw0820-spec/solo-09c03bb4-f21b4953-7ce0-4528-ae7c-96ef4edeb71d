"""发布标识查询与回退(准备备件 / 切换发布目录)。

- 发布标识由 /release/patrol 的 (dev, inode, ctime, mtime, size) 派生: 发布目录每次
  原子换版都产生新 inode, 即使重发内容完全相同, 标识也会变 —— 切换时据此判 409。
- 回退分两阶段: 准备(把采样到的运行中 ELF 复制为发布目录下的隐藏备件文件)与
  切换(同目录原子改名覆盖 /release/patrol, 与正常发版的 cp+mv 同级原子性)。
  准备期间换样与正常发版都不受影响; 已受理的工单持有备件副本, 采样退役后仍用原采样。
- 切换前复核发布标识: 与准备时不一致即 409 release_changed, 已生效的发布文件不动。
- 准备/切换失败只影响备件临时文件, 已生效的发布文件保持可用。
"""
from __future__ import annotations

import hashlib
import os
import shutil
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .store import SampleStore

DELETED_SUFFIX = " (deleted)"  # 内核在 exe 被替换后给 /proc/<pid>/exe 加的后缀


class ReleaseError(Exception):
    """发布查询/回退失败, reason 映射到 HTTP 状态码见 main.py。"""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason}: {detail}" if detail else reason)


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _check_executable_elf(path: Path) -> None:
    """切换前确认是完整的 ELF 可执行文件(采样源已经过 PIE+调试信息校验, 这里防截断/损坏)。"""
    with open(path, "rb") as f:
        head = f.read(20)
    if len(head) < 20 or head[:4] != b"\x7fELF":
        raise ReleaseError("not_an_executable", f"{path} is not a complete ELF file")
    e_type = head[16] if head[5] != 2 else head[17]  # EI_DATA: 1=LE 2=BE; e_type 低字节
    if e_type not in (2, 3):  # ET_EXEC / ET_DYN
        raise ReleaseError("not_an_executable", f"{path} is not an executable ELF (e_type={e_type})")


@dataclass
class RollbackTicket:
    """已受理的回退工单; 只存于内存, 备件文件落盘(发布目录下的隐藏文件)。"""

    id: str
    sample_id: str
    sample_exe_path: str
    expected_release_id: str  # 准备时值班员带来的发布标识, 切换时复核
    prepared_path: Path
    created_at: str
    applied: bool = False
    result: dict | None = None


class ReleaseManager:
    def __init__(self, release_dir: Path | str, exe_name: str = "patrol") -> None:
        # resolve: 内核回报的 exe_path 是解析符号链接后的真实路径, 比较时要一致
        self._dir = Path(release_dir).resolve()
        self._exe = exe_name
        self._lock = threading.Lock()
        self._tickets: dict[str, RollbackTicket] = {}
        self._clean_leftovers()

    @property
    def live_path(self) -> Path:
        return self._dir / self._exe

    def _clean_leftovers(self) -> None:
        """工单不跨重启, 启动时清掉残留的备件/临时文件。"""
        try:
            for child in self._dir.iterdir():
                if child.name.startswith(".rollback-"):
                    child.unlink(missing_ok=True)
        except FileNotFoundError:
            pass

    # ---------- 发布标识 ----------

    @staticmethod
    def _release_id(st: os.stat_result) -> str:
        # 原子换版(rename)必换 inode 并刷新 ctime/mtime, 同内容重发也会得到新标识
        key = f"{st.st_dev}:{st.st_ino}:{st.st_ctime_ns}:{st.st_mtime_ns}:{st.st_size}"
        return "rel_" + hashlib.sha256(key.encode("ascii")).hexdigest()[:16]

    def current_release(self, name: str) -> dict:
        """发布目录中可执行文件的当前标识与内容摘要; 文件不存在 -> 404。"""
        if name != self._exe:
            raise ReleaseError(
                "release_not_found", f"no release named {name!r}; this service manages {self.live_path}"
            )
        try:
            st = os.stat(self.live_path)
            h = hashlib.sha256()
            with open(self.live_path, "rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(chunk)
        except FileNotFoundError:
            raise ReleaseError("release_not_found", f"{self.live_path} does not exist")
        return {
            "path": str(self.live_path),
            "release_id": self._release_id(st),
            "content_sha256": h.hexdigest(),
            "size": st.st_size,
            "modified_at": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
        }

    # ---------- 回退: 准备 ----------

    def prepare_rollback(
        self, store: SampleStore, sample_id: str, expected_release_id: str
    ) -> RollbackTicket:
        """
        受理回退: 核验采样号与发布标识, 把采样到的 ELF 复制为发布目录下的备件文件。
        只接受"从发布路径启动的巡检程序"的采样。准备失败不影响已生效的发布文件。
        """
        sample = store.acquire(sample_id)
        if sample is None:
            raise ReleaseError(
                "sample_not_found",
                "sample retired or never existed; only the latest successful sample is kept",
            )
        try:
            exe_path = sample.exe_path
            base = exe_path[: -len(DELETED_SUFFIX)] if exe_path.endswith(DELETED_SUFFIX) else exe_path
            if base != str(self.live_path):
                raise ReleaseError(
                    "not_release_path",
                    f"sample {sample_id} was taken from {exe_path}; "
                    f"only samples of a patrol started from {self.live_path} are accepted",
                )
            current = self.current_release(self._exe)
            if current["release_id"] != expected_release_id:
                raise ReleaseError(
                    "release_changed",
                    f"release id is now {current['release_id']}, client supplied "
                    f"{expected_release_id}; re-query GET /release/{self._exe} and retry",
                )
            ticket = RollbackTicket(
                id=f"rb_{uuid.uuid4().hex[:12]}",
                sample_id=sample.id,
                sample_exe_path=exe_path,
                expected_release_id=expected_release_id,
                prepared_path=self._dir / f".rollback-{uuid.uuid4().hex[:12]}",
                created_at=_utcnow(),
            )
            try:
                self._stage(sample.elf_path, ticket.prepared_path)
            except ReleaseError:
                raise
            except OSError as exc:
                raise ReleaseError(
                    "prepare_failed",
                    f"cannot stage rollback file from sample {sample_id}: {exc}; "
                    f"the live release {self.live_path} is untouched",
                )
            with self._lock:
                self._tickets[ticket.id] = ticket
            return ticket
        finally:
            store.release(sample)

    def _stage(self, src: Path, dest: Path) -> None:
        """完整复制 -> 校验 -> 赋可执行位 -> 原子落位 -> 目录 fsync; 失败清理临时文件。"""
        tmp = dest.with_name(dest.name + ".tmp")
        try:
            with open(src, "rb") as fsrc, open(tmp, "wb") as fdst:
                shutil.copyfileobj(fsrc, fdst, 1024 * 1024)
                fdst.flush()
                os.fsync(fdst.fileno())
            _check_executable_elf(tmp)
            os.chmod(tmp, 0o755)  # 下次启动直接 exec, 必须可执行
            os.replace(tmp, dest)
            _fsync_dir(self._dir)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise

    # ---------- 回退: 切换 ----------

    def apply_rollback(self, ticket_id: str, expected_release_id: str | None = None) -> dict:
        """
        切换: 复核发布标识未变后, 把备件原子改名覆盖 /release/patrol。
        正在运行的巡检进程不受影响(继续跑旧 inode); 下次启动使用采样里的程序。
        重复切换同一工单幂等返回首次结果。
        """
        with self._lock:
            ticket = self._tickets.get(ticket_id)
            if ticket is None:
                raise ReleaseError(
                    "rollback_not_found", f"no such rollback ticket: {ticket_id} (tickets do not survive API restarts)"
                )
            if ticket.applied:
                return ticket.result  # 幂等: 网络重试等场景直接返回首次切换结果
            if expected_release_id is not None and expected_release_id != ticket.expected_release_id:
                raise ReleaseError(
                    "release_changed",
                    f"client supplied {expected_release_id}, but the ticket was prepared against "
                    f"{ticket.expected_release_id}",
                )
            current = self.current_release(self._exe)
            if current["release_id"] != ticket.expected_release_id:
                raise ReleaseError(
                    "release_changed",
                    f"release changed since prepare (now {current['release_id']}, expected "
                    f"{ticket.expected_release_id}); re-query the release id and prepare again. "
                    f"The live release {self.live_path} is untouched",
                )
            if not ticket.prepared_path.is_file():
                raise ReleaseError(
                    "prepared_missing",
                    f"staged rollback file {ticket.prepared_path} is gone; prepare again",
                )
            try:
                _check_executable_elf(ticket.prepared_path)
                os.replace(ticket.prepared_path, self.live_path)  # 同目录原子改名, 一次切换
                _fsync_dir(self._dir)
            except ReleaseError:
                raise
            except OSError as exc:
                raise ReleaseError(
                    "apply_failed",
                    f"cannot switch {self.live_path}: {exc}; the previous release is left in place",
                )
            new = self.current_release(self._exe)
            ticket.applied = True
            ticket.result = {
                "ticket_id": ticket.id,
                "sample_id": ticket.sample_id,
                "path": str(self.live_path),
                "previous_release_id": ticket.expected_release_id,
                "release_id": new["release_id"],
                "content_sha256": new["content_sha256"],
                "applied_at": _utcnow(),
            }
            return ticket.result
