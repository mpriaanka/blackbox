"""Optional eBPF collector (Linux, root, python3-bpfcc).

Adds what procfs cannot give: *true* run-queue latency per task and block-layer
bytes attributed to the task that issued them. Emits:
    sched.delay  per pid  (+ one aggregate pid=0 "*all*")
    disk.io      per pid  (pid>0 only; the pid=0 aggregate comes from diskstats)
    mem.oom_kill (src="ebpf")
"""
from __future__ import annotations

from pathlib import Path

from ..schema import ALL_PROCS, Event, Kind

_PROG = Path(__file__).resolve().parent.parent / "bpf" / "blackbox.c"


def _c(raw) -> str:
    return bytes(raw).split(b"\0", 1)[0].decode("utf-8", "replace")


class EbpfCollector:
    name = "ebpf"

    def __init__(self, cfg):
        self.cfg = cfg
        self.b = None
        self._oom: list[int] = []

    def start(self) -> None:
        import os
        if os.geteuid() != 0:
            raise PermissionError("eBPF needs root")
        from bcc import BPF                       # ImportError -> caller falls back
        self.b = BPF(text=_PROG.read_text(encoding="utf-8"))
        self.b["oom_events"].open_perf_buffer(lambda cpu, data, size: self._on_oom(data))

    def _on_oom(self, data) -> None:
        ev = self.b["oom_events"].event(data)
        self._oom.append(int(ev.pid))

    def close(self) -> None:
        if self.b is not None:
            self.b.cleanup()
            self.b = None

    def poll(self, now: float) -> list[Event]:
        if self.b is None:
            return []
        self.b.perf_buffer_poll(timeout=0)
        out: list[Event] = []

        lat = self.b["lat"]
        rows = [(k.value, v.total_ns, v.max_ns, v.count, _c(v.comm)) for k, v in lat.items()]
        lat.clear()
        tot = sum(r[1] for r in rows) / 1e6
        mx = max((r[2] for r in rows), default=0) / 1e6
        out.append(Event(now, Kind.SCHED_DELAY, 0, ALL_PROCS, src=self.name,
                         data=dict(total_ms=round(tot, 2), max_ms=round(mx, 2),
                                   count=sum(r[3] for r in rows))))
        for pid, total, mxn, cnt, comm in sorted(rows, key=lambda r: -r[1])[: self.cfg.top_n]:
            out.append(Event(now, Kind.SCHED_DELAY, pid, comm, src=self.name,
                             data=dict(total_ms=round(total / 1e6, 2),
                                       max_ms=round(mxn / 1e6, 2), count=cnt)))

        io = self.b["io"]
        irows = [(k.value, v.rd, v.wr, v.ops, _c(v.comm)) for k, v in io.items()]
        io.clear()
        for pid, rd, wr, ops, comm in sorted(irows, key=lambda r: -(r[1] + r[2]))[: self.cfg.top_n]:
            if rd + wr:
                out.append(Event(now, Kind.DISK_IO, pid, comm, src=self.name,
                                 data=dict(rd_bytes=rd, wr_bytes=wr, ops=ops,
                                           avg_lat_ms=None, max_lat_ms=None)))
        for pid in self._oom:
            out.append(Event(now, Kind.OOM_KILL, pid, "", data={"src": "ebpf"}, src=self.name))
        self._oom.clear()
        return out
