"""Windows collector - PLANNED (phase 2). See docs/WINDOWS.md for the design.

The recorder, detector, analyzer and reports are OS-independent; porting means
implementing ONE class here that emits the same `Event`s (docs of schema.py):

    sys.sample   <- PDH counters / GetSystemTimes / GlobalMemoryStatusEx
    proc.sample  <- ETW Microsoft-Windows-Kernel-Process + Kernel-Disk (per-PID bytes)
    sched.delay  <- ETW Microsoft-Windows-Kernel-Thread CSwitch (ReadyThread -> CSwitch)
    disk.io      <- ETW Microsoft-Windows-Kernel-Disk DiskIo (IRP issue -> complete)
    mem.oom_kill <- Resource-Exhaustion-Detector event 2004 (system log)
"""
from .base import CollectorUnavailable


class WindowsCollector:
    name = "etw"

    def __init__(self, cfg=None):
        raise CollectorUnavailable(
            "Windows/ETW collector is not implemented yet (Linux is phase 1). "
            "See docs/WINDOWS.md.")
