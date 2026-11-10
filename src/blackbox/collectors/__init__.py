"""Collectors turn OS-specific telemetry into common `Event`s.

Linux  : ProcfsCollector (always available) + EbpfCollector (optional, root)
Windows: EtwCollector    (planned - see etw_stub.py for the contract)
"""
import sys


def default_collectors(cfg):
    """Pick collectors for the running OS. Returns (collectors, notes)."""
    notes: list[str] = []
    if sys.platform.startswith("linux"):
        from .procfs import ProcfsCollector
        ebpf = None
        if cfg.use_ebpf:
            try:
                from .ebpf import EbpfCollector
                ebpf = EbpfCollector(cfg)
                ebpf.start()
                notes.append("eBPF collector active (per-process sched latency + block I/O + OOM)")
            except Exception as exc:  # no bcc, no root, old kernel ...
                ebpf = None
                notes.append(f"eBPF unavailable ({exc}); using procfs/PSI only")
        proc = ProcfsCollector(cfg, emit_sched=ebpf is None)
        cols = [proc] + ([ebpf] if ebpf else [])
        return cols, notes
    if sys.platform == "win32":
        from .etw_stub import EtwCollector
        return [EtwCollector(cfg)], notes
    raise RuntimeError(f"unsupported platform: {sys.platform}")
