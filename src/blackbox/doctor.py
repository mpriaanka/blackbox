"""`blackbox doctor` - tells you exactly which capabilities this machine has."""
from __future__ import annotations

import os
import platform
import re
import shutil
import sys
from pathlib import Path

from .config import Config

OK, WARN, BAD = "\033[32m ok \033[0m", "\033[33mwarn\033[0m", "\033[31mFAIL\033[0m"


def run(cfg: Config) -> int:
    rows: list[tuple[str, str, str]] = []
    add = lambda s, name, note="": rows.append((s, name, note))  # noqa: E731

    add(OK if sys.version_info >= (3, 11) else WARN if sys.version_info >= (3, 10) else BAD,
        "Python >= 3.10 (3.11 for TOML configs)", platform.python_version())
    add(OK if sys.platform.startswith("linux") else WARN, "Platform", f"{platform.system()} {platform.release()}")
    root = hasattr(os, "geteuid") and os.geteuid() == 0
    add(OK if root else WARN, "Running as root", "needed for eBPF, /dev/kmsg and other users' /proc/<pid>/io")
    for res in ("cpu", "memory", "io"):
        add(OK if Path(f"/proc/pressure/{res}").exists() else WARN, f"PSI /proc/pressure/{res}",
            "falls back to iowait for I/O" if res == "io" else "")
    add(OK if Path("/proc/self/io").exists() else WARN, "/proc/<pid>/io (per-process disk bytes)")
    add(OK if Path("/proc/self/schedstat").exists() else WARN, "/proc/<pid>/schedstat (run-queue delay)",
        "needs CONFIG_SCHEDSTATS")
    try:
        fd = os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK); os.close(fd); km = True
    except OSError:
        km = False
    add(OK if km else WARN, "/dev/kmsg readable (OOM-kill detection)", "falls back to /proc/vmstat oom_kill counter")
    try:
        import bcc  # noqa: F401
        add(OK, "bcc python module (eBPF)", getattr(bcc, "__version__", ""))
    except Exception as exc:
        add(WARN, "bcc python module (eBPF)", f"missing: {exc}. `make deps` installs python3-bpfcc")
    add(OK if Path("/sys/kernel/btf/vmlinux").exists() else WARN, "Kernel BTF", "recommended for eBPF")
    add(OK if Path("/sys/kernel/tracing").exists() or Path("/sys/kernel/debug/tracing").exists() else WARN,
        "tracefs mounted (tracepoints)")
    d = Path(cfg.data_dir)
    probe = d if d.exists() else d.parent
    add(OK if os.access(probe, os.W_OK) else BAD, f"data dir writable: {cfg.data_dir}",
        "use --data-dir ~/.local/share/blackbox if not root")
    free = shutil.disk_usage(probe).free / 1e6 if probe.exists() else 0
    need = cfg.segment_bytes * cfg.max_segments / 1e6
    add(OK if free > need * 2 else BAD, "disk space for ring log", f"{free:.0f} MB free, {need:.0f} MB needed")

    for s, name, note in rows:
        print(f" [{s}] {name:<48} {note}")
    return 1 if any(s == BAD for s, _, _ in rows) else 0


MIN_KERNEL = (4, 15)


def preflight(cfg: Config) -> tuple[list[str], list[str]]:
    """Start-up check for `record` (FR-19). Returns (fatal errors, warnings)."""
    fatal: list[str] = []
    warn: list[str] = []
    if not sys.platform.startswith("linux"):
        fatal.append(f"unsupported platform '{sys.platform}': BlackBox records on Linux (Windows/ETW is planned).")
        return fatal, warn
    m = re.match(r"(\d+)\.(\d+)", platform.release())
    if m and (int(m.group(1)), int(m.group(2))) < MIN_KERNEL:
        fatal.append(f"kernel {platform.release()} is older than the minimum supported "
                     f"{MIN_KERNEL[0]}.{MIN_KERNEL[1]}; upgrade the kernel.")
    for f in ("/proc/stat", "/proc/meminfo", "/proc/diskstats"):
        if not os.access(f, os.R_OK):
            fatal.append(f"{f} is not readable - is /proc mounted?")
    if not Path("/proc/pressure/memory").exists():
        warn.append("kernel has no PSI (/proc/pressure, needs 4.20+ and psi=1): stall detection will use iowait only.")
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        warn.append("not running as root: eBPF, kernel-log OOM detection and other users' per-process I/O are unavailable.")
    return fatal, warn
