"""Controlled load generators for live demos. Each one renames its process
(prctl PR_SET_NAME) so the report shows an obvious culprit name.

All are bounded: a hard time limit, a bounded scratch file, and the memory hog
refuses to push the machine below `leave_mb` of available RAM unless asked."""
from __future__ import annotations

import multiprocessing as mp
import os
import time
from pathlib import Path


def _name(n: str) -> None:
    try:
        import ctypes
        ctypes.CDLL(None).prctl(15, n.encode()[:15], 0, 0, 0)   # PR_SET_NAME
    except Exception:
        pass


def _avail_mb() -> float:
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) / 1024
    return 0.0


def io_hog(seconds: float, scratch: str, max_mb: int = 512) -> None:
    _name("bb-io-hog")
    Path(scratch).mkdir(parents=True, exist_ok=True)
    path = Path(scratch) / "bb-io-hog.tmp"
    chunk = os.urandom(4 * 1024 * 1024)
    end = time.monotonic() + seconds
    try:
        with open(path, "wb", buffering=0) as f:
            while time.monotonic() < end:
                f.seek(0)
                for _ in range(max_mb // 4):
                    f.write(chunk)
                    os.fsync(f.fileno())               # force it to the device
                    if time.monotonic() >= end:
                        break
    finally:
        path.unlink(missing_ok=True)


def mem_hog(seconds: float, leave_mb: int = 400, step_mb: int = 64, rate_s: float = 0.25) -> None:
    _name("bb-mem-hog")
    hold: list[bytearray] = []
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if _avail_mb() - step_mb > leave_mb:
            b = bytearray(step_mb * 1024 * 1024)
            for i in range(0, len(b), 4096):
                b[i] = 1                                # touch every page so it is really resident
            hold.append(b)
        time.sleep(rate_s)
    hold.clear()


def cpu_hog(seconds: float) -> None:
    _name("bb-cpu-hog")
    end = time.monotonic() + seconds
    x = 0
    while time.monotonic() < end:
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF


def run(kind: str, seconds: float, scratch: str, leave_mb: int = 400, workers: int | None = None) -> None:
    if kind == "io":
        procs = [mp.Process(target=io_hog, args=(seconds, scratch)) for _ in range(2)]
    elif kind == "mem":
        procs = [mp.Process(target=mem_hog, args=(seconds, leave_mb))]
    elif kind == "cpu":
        n = workers if workers else (os.cpu_count() or 1) * 2
        procs = [mp.Process(target=cpu_hog, args=(seconds,)) for _ in range(max(1, n))]
    else:
        raise ValueError("kind must be io|mem|cpu")
    for p in procs:
        p.start()
    for p in procs:
        p.join()
