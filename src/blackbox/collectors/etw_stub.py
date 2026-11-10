"""Windows (ETW) collector - PLANNED, not implemented yet.

The rest of BlackBox is OS-independent: it only needs a collector that yields
`Event`s following the contract in schema.py. A Windows collector therefore has
to produce, once per tick:

  sys.sample    <- PDH counters: \\Processor(_Total)\\% Processor Time,
                   \\Memory\\Available MBytes, \\PhysicalDisk(_Total)\\% Disk Time
  proc.sample   <- per-process working set / IO bytes (PDH or NtQuerySystemInformation)
  sched.delay   <- ETW provider Microsoft-Windows-Kernel-Process / CSwitch
                   (ReadyTime -> wait time)
  disk.io       <- ETW provider Microsoft-Windows-Kernel-Disk (DiskIo events)
  mem.oom_kill  <- Resource-Exhaustion-Detector event 2004

Suggested route in Python: `pywintrace` (ETW) + `psutil`/`pywin32` (PDH).
"""
from __future__ import annotations


class EtwCollector:
    name = "etw"

    def __init__(self, cfg):
        raise NotImplementedError("Windows/ETW collector is not implemented yet. "
                                  "See the docstring of this module for the contract.")
