"""Small shared helpers (formatting, host info)."""
from __future__ import annotations

import socket
import time


def fmt_bytes(n: float) -> str:
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def fmt_ts(ts: float, ms: bool = False) -> str:
    t = time.localtime(ts)
    base = time.strftime("%H:%M:%S", t)
    return f"{base}.{int((ts % 1) * 1000):03d}" if ms else base


def fmt_dt(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def hostname() -> str:
    try:
        return socket.gethostname()
    except OSError:
        return "unknown"
