"""Deterministic synthetic incidents. They run through the *real* detector and
analyzer, so `blackbox simulate` demonstrates the full pipeline on any machine
(no root, no eBPF, no risk) - ideal for a laptop demo and for the test-suite."""
from __future__ import annotations

import random

from .config import Config
from .schema import ALL_PROCS, Event, Kind

SCENARIOS = ("io", "mem", "cpu", "hang", "victim", "shared")
# shared: two processes split the blame evenly - the report must say so, not pick one
# victim: a small innocent process is OOM-killed because a big one ate the memory
T0 = 1_730_000_000.0
MB = 1_000_000


def _sys(ts, **kw) -> Event:
    d = dict(dt=1.0, cpu_pct=12.0, iowait_pct=1.0, mem_total_mb=8000.0, mem_avail_mb=5200.0,
             mem_avail_pct=65.0, swap_used_mb=0.0, load1=0.8, ncpu=4, psi_cpu_some=1.0,
             psi_mem_some=0.0, psi_mem_full=0.0, psi_io_some=1.0, psi_io_full=0.0,
             majflt_ps=2.0, swap_io_ps=0.0, proc_rd_b=0, proc_wr_b=0, proc_cpu_ms=0.0)
    d.update(kw)
    return Event(ts, Kind.SYS_SAMPLE, data=d, src="sim")


def _proc(ts, pid, comm, rss=50.0, cpu=0.0, rd=0, wr=0, maj=0, sch=0.0) -> Event:
    return Event(ts, Kind.PROC_SAMPLE, pid, comm, src="sim",
                 data=dict(rss_mb=rss, cpu_ms=cpu, rd_b=rd, wr_b=wr, majflt=maj, sched_ms=sch))


def generate(scenario: str, seed: int = 7, length: int = 40, fault_at: int = 24,
             scale: float = 1.0, decoy: bool = False) -> list[Event]:
    """`length` seconds of 1 Hz telemetry; the fault starts at `fault_at`."""
    if scenario not in SCENARIOS:
        raise ValueError(f"scenario must be one of {SCENARIOS}")
    rnd = random.Random(seed)
    mem_scn = scenario in ("mem", "victim")
    ev: list[Event] = [Event(T0 - 1, Kind.LIFECYCLE, data=dict(state="start", version="sim"), src="sim")]
    rss_leak = 300.0
    for i in range(length):
        ts = T0 + i
        f = max(0, i - fault_at)                 # seconds since the fault began
        procs = [_proc(ts, 1, "systemd", 12, 3, 0, 0), _proc(ts, 900, "sshd", 9, 1, 0, 0),
                 _proc(ts, 1500, "postgres", 410, 60 + rnd.randint(0, 20), 400_000, 600_000),
                 _proc(ts, 2200, "chrome", 900, 120 + rnd.randint(0, 40), 100_000, 50_000)]
        if decoy:   # a busy-but-steady neighbour: heavy before, during and after - NOT the cause
            procs.append(_proc(ts, 3100, "indexer", 1200, 450 + rnd.randint(0, 50), 6 * MB, 6 * MB))
        sysk = dict(proc_cpu_ms=190.0 + rnd.randint(0, 40), proc_rd_b=500_000, proc_wr_b=650_000)
        avail, pct = 5200.0, 65.0
        extra = {}
        if scenario in ("io", "shared") and f:
            bw = int((55 + 6 * f) * scale * MB * (1 + 0.1 * rnd.random()))
            if scenario == "shared":
                bw //= 2
                procs.append(_proc(ts, 4243, "rsync", 60, 120, 20 * MB, int(bw * (0.9 + 0.2 * rnd.random()))))
            procs.append(_proc(ts, 4242, "backup-agent", 80, 150, 20 * MB, bw))
            sysk["proc_rd_b"] += 20 * MB; sysk["proc_wr_b"] += bw
            extra = dict(psi_io_full=min(95.0, 8.0 * f), psi_io_some=min(99.0, 12.0 * f),
                         iowait_pct=min(80.0, 9.0 * f), cpu_pct=18.0)
            ev.append(Event(ts, Kind.DISK_IO, 0, ALL_PROCS, src="sim",
                            data=dict(rd_bytes=sum(p.data["rd_b"] for p in procs), wr_bytes=sum(p.data["wr_b"] for p in procs), ops=3000,
                                      avg_lat_ms=min(900.0, 4 + 60 * f), max_lat_ms=None)))
        elif mem_scn and f:
            rss_leak = 300.0 + 420.0 * scale * f
            avail = max(150.0, 5200.0 - 420.0 * scale * f)
            if scenario == "victim":
                procs.append(_proc(ts, 812, "cron", 15, 1, 0, 0))
            pct = round(100 * avail / 8000.0, 2)
            procs.append(_proc(ts, 7777, "leaky-java", rss_leak, 900, 0, 0, maj=200 * f))
            extra = dict(psi_mem_full=min(90.0, 6.0 * f), psi_mem_some=min(95.0, 9.0 * f),
                         swap_io_ps=900.0 * f, majflt_ps=300.0 * f, swap_used_mb=min(2000.0, 150.0 * f))
        elif scenario == "cpu" and f:
            procs += [_proc(ts, 5150, "ffmpeg", 300, int(3600 * scale) + rnd.randint(0, 200), 2 * MB, 0, sch=40 * f)]
            procs.append(_proc(ts, 1500, "postgres", 410, 60, 400_000, 600_000, sch=120 * f))
            extra = dict(cpu_pct=99.0, psi_cpu_some=min(98.0, 20.0 * f), load1=2 + 2 * f)
            ev.append(Event(ts, Kind.SCHED_DELAY, 0, ALL_PROCS, src="sim",
                            data=dict(total_ms=300.0 * f, max_ms=min(2500.0, 140.0 * f), count=40)))
        elif scenario == "hang":
            if f:                          # the machine freezes: nothing is recorded any more
                break
            if i >= fault_at - 8:          # heavy writer ramps up, PSI stays just under the trigger
                procs.append(_proc(ts, 4242, "backup-agent", 80, 150, 20 * MB, 400 * MB))
                sysk["proc_rd_b"] += 20 * MB; sysk["proc_wr_b"] += 400 * MB
                extra = dict(psi_io_full=25.0)
        # machine-wide totals = sum of tracked processes + ~3% untracked small fry
        sysk["proc_rd_b"] = int(sum(p.data["rd_b"] for p in procs) * 1.03)
        sysk["proc_wr_b"] = int(sum(p.data["wr_b"] for p in procs) * 1.03)
        sysk["proc_cpu_ms"] = round(sum(p.data["cpu_ms"] for p in procs) * 1.03, 1)
        ev.append(_sys(ts, mem_avail_mb=avail, mem_avail_pct=pct, **sysk, **extra))
        ev.extend(procs)
        ev.append(Event(ts, Kind.HEARTBEAT, src="sim", data=dict(jitter_s=0.01, poll_ms=4.0)))
        if mem_scn and pct <= 3.0 and not any(e.kind == Kind.OOM_KILL for e in ev):
            vpid, vname = (812, "cron") if scenario == "victim" else (7777, "leaky-java")
            ev.append(Event(ts + 0.5, Kind.OOM_KILL, vpid, vname,
                            data=dict(src="kmsg", rss_mb=round(rss_leak, 1)), src="sim"))
    return ev


def run(scenario: str, out_dir: str, cfg: Config | None = None) -> dict | None:
    from .analyzer import analyze
    from .detector import Detector, Trigger
    from .report import write_all
    cfg = cfg or Config()
    events = generate(scenario)
    det = Detector(cfg)
    trigs = [t for t in (det.feed(e) for e in events) if t]
    # an OOM kill is the most informative report of its incident; else the first trigger
    trig = next((t for t in trigs if t.rule == "oom_kill"), trigs[0] if trigs else None)
    if not trig:                           # 'hang': the log simply ends
        last = max(e.ts for e in events)
        trig = Trigger(last, "abrupt_end", "stall", "last sample before the machine froze")
    inc = analyze(events, trig, cfg)
    inc["id"] += f"-{scenario}"
    from .recorder import window_events
    inc["_paths"] = write_all(inc, out_dir, window_events(events, trig, cfg))
    return inc
