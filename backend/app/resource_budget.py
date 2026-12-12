"""Small, dependency-free resource budget shared by online and desktop engines."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
import sys
from contextlib import contextmanager
from threading import BoundedSemaphore
from typing import Iterator

_GIB = 1024 ** 3


def _system_memory() -> tuple[int, int]:
    """Return (effective total, currently available) bytes with container limits."""
    total = available = 0
    if os.name == "nt":
        class _MemoryStatusEx(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        try:
            status = _MemoryStatusEx()
            status.dwLength = ctypes.sizeof(status)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                total, available = int(status.ullTotalPhys), int(status.ullAvailPhys)
        except (AttributeError, OSError):
            pass
    else:
        try:
            page_size = int(os.sysconf("SC_PAGE_SIZE"))
            total = int(os.sysconf("SC_PHYS_PAGES")) * page_size
            available = int(os.sysconf("SC_AVPHYS_PAGES")) * page_size
        except (AttributeError, OSError, ValueError):
            pass
        if sys.platform.startswith("linux"):
            try:
                values = {}
                with open("/proc/meminfo", encoding="ascii") as meminfo:
                    for line in meminfo:
                        key, value, *_ = line.split()
                        if key in {"MemTotal:", "MemAvailable:"}:
                            values[key] = int(value) * 1024
                total = values.get("MemTotal:", total)
                available = values.get("MemAvailable:", available)
            except (OSError, ValueError):
                pass

    if total <= 0:
        # Conservative fallback for hosts where the OS memory API is unavailable.
        total, available = 8 * _GIB, 4 * _GIB

    # Honour cgroup limits so Docker/WSL does not size pools from the host's RAM.
    for limit_path, usage_path in (
        ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory.current"),
        ("/sys/fs/cgroup/memory/memory.limit_in_bytes", "/sys/fs/cgroup/memory/memory.usage_in_bytes"),
    ):
        try:
            raw_limit = Path(limit_path).read_text(encoding="ascii").strip()
            if raw_limit == "max":
                continue
            limit = int(raw_limit)
            if 0 < limit < total:
                usage = int(Path(usage_path).read_text(encoding="ascii").strip())
                total = limit
                available = min(available, max(0, limit - usage))
                break
        except (OSError, ValueError):
            continue

    return total, max(0, min(available, total))


def scan_workers(task_count: int, *, ceiling: int = 12) -> int:
    """Use modest I/O concurrency on 6–8 GB computers; never create idle threads."""
    if task_count <= 1:
        return 1
    total, available = _system_memory()
    if total <= 4 * _GIB:
        workers = 4
    elif total <= 8 * _GIB:
        workers = 6
    elif total <= 16 * _GIB:
        workers = 8
    else:
        workers = 12
    if available < 1 * _GIB:
        workers = min(workers, 2)
    elif available < 2 * _GIB:
        workers = min(workers, 4)
    elif available < 3 * _GIB:
        workers = min(workers, 6)
    return max(1, min(task_count, workers, max(1, ceiling)))


def _scan_concurrency() -> int:
    total, available = _system_memory()
    if available < 2 * _GIB or total <= 4 * _GIB:
        return 1
    if total <= 8 * _GIB:
        return 2
    if total <= 16 * _GIB:
        return 3
    return 4


_SCAN_SLOTS = BoundedSemaphore(_scan_concurrency())


class ScanCapacityError(RuntimeError):
    """Raised when this process is already using its memory-aware scan slots."""


def acquire_scan_slot() -> bool:
    return _SCAN_SLOTS.acquire(blocking=False)


def release_scan_slot() -> None:
    _SCAN_SLOTS.release()


@contextmanager
def scan_slot() -> Iterator[None]:
    if not acquire_scan_slot():
        raise ScanCapacityError("The scanner is busy. Please retry shortly.")
    try:
        yield
    finally:
        release_scan_slot()
