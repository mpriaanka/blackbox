"""Common event format.

Every collector on every OS (Linux eBPF / procfs, Windows ETW) emits `Event`
objects with this exact shape. The recorder, detector, analyzer and report
generator only ever see `Event`s, so they are 100% OS-independent.

Serialized form (one JSON object per line, "JSONL"):

    {"v":1,"ts":1730000000.123,"k":"proc.sample","os":"linux","src":"procfs",
     "pid":4242,"comm":"backup-agent","d":{...}}

Event kinds and the keys of their `data` dict (the "contract" a new OS
collector must fulfil):

  sys.sample    one per tick, whole machine
      dt, cpu_pct, iowait_pct, mem_total_mb, mem_avail_mb, mem_avail_pct,
      swap_used_mb, load1, ncpu,
      psi_cpu_some, psi_mem_some, psi_mem_full, psi_io_some, psi_io_full
          (% of the last tick tasks were stalled; None if the OS can't tell)
      majflt_ps, swap_io_ps,
      proc_rd_b, proc_wr_b, proc_cpu_ms      (totals over ALL processes; they
          are the denominators for "process X caused N% of ...")
  proc.sample   one per interesting process per tick (top-N by RSS/IO/CPU)
      rss_mb, cpu_ms, rd_b, wr_b, majflt, sched_ms   (all but rss are per-tick deltas;
      sched_ms = time spent runnable-but-waiting)
  sched.delay   time runnable-but-not-running (scheduling latency)
      total_ms, max_ms, count   (pid=0, comm="*all*" is the system aggregate)
  disk.io       block-layer view
      rd_bytes, wr_bytes, ops, avg_lat_ms, max_lat_ms
  mem.oom_kill  the kernel killed `pid`/`comm`
      src ("ebpf" | "kmsg" | "inferred"), rss_mb (optional)
  bb.heartbeat  recorder liveness
      jitter_s (how late this tick ran), poll_ms
  bb.lifecycle  state = "start" | "stop"; boot_id, version
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

SCHEMA_VERSION = 1


class Kind:
    SYS_SAMPLE = "sys.sample"
    PROC_SAMPLE = "proc.sample"
    SCHED_DELAY = "sched.delay"
    DISK_IO = "disk.io"
    OOM_KILL = "mem.oom_kill"
    HEARTBEAT = "bb.heartbeat"
    LIFECYCLE = "bb.lifecycle"


ALL_PROCS = "*all*"  # comm used for system-wide aggregate sched.delay events


@dataclass(slots=True)
class Event:
    ts: float                      # wall clock, seconds since epoch
    kind: str
    pid: int = 0
    comm: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    os: str = "linux"
    src: str = ""                  # which collector produced it

    def to_json(self) -> str:
        return json.dumps(
            {"v": SCHEMA_VERSION, "ts": round(self.ts, 3), "k": self.kind,
             "os": self.os, "src": self.src, "pid": self.pid,
             "comm": self.comm, "d": self.data},
            separators=(",", ":"),
        )

    @classmethod
    def from_json(cls, line: str) -> "Event":
        o = json.loads(line)
        return cls(ts=float(o["ts"]), kind=o["k"], pid=int(o.get("pid", 0)),
                   comm=o.get("comm", ""), data=o.get("d", {}),
                   os=o.get("os", "linux"), src=o.get("src", ""))
