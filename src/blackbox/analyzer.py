"""Timeline reconstruction + culprit attribution.

Input : a list of `Event`s around an incident and the `Trigger` that fired.
Output: a JSON-serialisable dict ("incident") consumed by report.py.

Attribution is deliberately simple and explainable - for each resource we add
up what each process consumed in the `pre_s` seconds before the trigger and
divide by the machine-wide total recorded in the same window:

    share(pid, io)  = bytes(pid) / bytes(all processes)
    share(pid, cpu) = cpu_ms(pid) / cpu_ms(all processes)
    share(pid, mem) = RSS growth(pid) / total memory growth
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from .config import Config
from .detector import RULES, Trigger
from .schema import ALL_PROCS, Event, Kind
from .util import fmt_bytes, fmt_dt, hostname

_WHAT = {"mem": "the memory exhaustion", "io": "the I/O stall", "cpu": "the CPU saturation",
         "sched": "the scheduling-latency spike", "stall": "the system stall",
         "manual": "the snapshot"}
_PREF = ("io", "mem", "cpu")           # tie-break order when picking the headline
# A resource is only named as the cause if the top process used a meaningful amount of it;
# "100% of 8 KB" is a coincidence, not a culprit.
_MIN_ABS = {"io": 1_048_576.0, "cpu": 300.0, "mem": 5.0}      # bytes, cpu-ms, MB


@dataclass
class _Acc:
    pid: int
    comm: str = ""
    io_rd: int = 0
    io_wr: int = 0
    ebpf_io: int = 0
    cpu_ms: float = 0.0
    majflt: int = 0
    sched_ms: float = 0.0
    rss0: float | None = None
    rss1: float = 0.0
    rss_peak: float = 0.0


def _group_by_comm(rows: list[dict]) -> list[dict]:
    """Workers of one program (chrome, nginx, a forking backup job...) are one
    culprit: merge rows sharing a process name, keep the heaviest pid."""
    merged: dict[str, dict] = {}
    for r in sorted(rows, key=lambda r: -r["value"]):
        m = merged.get(r["comm"])
        if m is None:
            merged[r["comm"]] = dict(r, count=1)
            continue
        m["count"] += 1
        m["value"] = round(m["value"] + r["value"], 2)
        m["share"] = round(min(100.0, m["share"] + r["share"]), 1)
        for k, v in r.items():
            if k in ("read", "written", "rss_mb", "majflt") and isinstance(v, (int, float)):
                m[k] = m.get(k, 0) + v
    return sorted(merged.values(), key=lambda r: -r["value"])


def analyze(events: list[Event], trig: Trigger, cfg: Config, history_s: float = 60.0) -> dict:
    events = sorted(events, key=lambda e: e.ts)
    t = trig.ts
    pre0 = t - cfg.pre_s

    # --- RSS baseline: last known RSS at/before the start of the pre window
    base_rss: dict[int, float] = {}
    comm_of: dict[int, str] = {}
    for e in events:
        if e.kind == Kind.PROC_SAMPLE:
            comm_of[e.pid] = e.comm
            if e.ts <= pre0:
                base_rss[e.pid] = e.data.get("rss_mb", 0.0)

    pre = [e for e in events if pre0 < e.ts <= t]
    accs: dict[int, _Acc] = {}
    sys_pre = [e for e in pre if e.kind == Kind.SYS_SAMPLE]
    agg_io = 0
    has_ebpf_io = False
    for e in pre:
        d = e.data
        if e.kind == Kind.PROC_SAMPLE:
            a = accs.setdefault(e.pid, _Acc(e.pid, e.comm))
            a.comm = e.comm or a.comm        # a process may rename itself: report its latest name
            a.io_rd += d.get("rd_b", 0); a.io_wr += d.get("wr_b", 0)
            a.cpu_ms += d.get("cpu_ms", 0.0); a.majflt += d.get("majflt", 0)
            a.sched_ms += d.get("sched_ms", 0.0)
            rss = d.get("rss_mb", 0.0)
            if a.rss0 is None:
                a.rss0 = base_rss.get(e.pid, rss)
            a.rss1 = rss
            a.rss_peak = max(a.rss_peak, rss)
        elif e.kind == Kind.DISK_IO:
            if e.pid > 0:
                has_ebpf_io = True
                a = accs.setdefault(e.pid, _Acc(e.pid, e.comm))
                a.comm = e.comm or a.comm
                a.ebpf_io += d.get("rd_bytes", 0) + d.get("wr_bytes", 0)
            else:
                agg_io += d.get("rd_bytes", 0) + d.get("wr_bytes", 0)
        elif e.kind == Kind.SCHED_DELAY and e.pid > 0:
            a = accs.setdefault(e.pid, _Acc(e.pid, e.comm))
            a.comm = e.comm or a.comm
            a.sched_ms += d.get("total_ms", 0.0)

    tot_io_proc = sum(e.data.get("proc_rd_b", 0) + e.data.get("proc_wr_b", 0) for e in sys_pre)
    tot_cpu = sum(e.data.get("proc_cpu_ms", 0.0) for e in sys_pre)

    # --- per-dimension ranking
    dims: dict[str, list[dict]] = {}

    def rank(name, val, total, unit, extra=None, min_val=0.0):
        rows = []
        for a in accs.values():
            v = val(a)
            if v > min_val:
                rows.append(dict(pid=a.pid, comm=a.comm, value=round(v, 2), unit=unit,
                                 share=round(min(100.0, 100.0 * v / total), 1) if total else 0.0,
                                 **(extra(a) if extra else {})))
        dims[name] = _group_by_comm(rows)[:6]

    if has_ebpf_io:
        den = max(sum(a.ebpf_io for a in accs.values()), agg_io, 1)
        rank("io", lambda a: a.ebpf_io, den, "bytes")
    else:
        rank("io", lambda a: a.io_rd + a.io_wr, tot_io_proc, "bytes",
             lambda a: dict(read=a.io_rd, written=a.io_wr))
    rank("cpu", lambda a: a.cpu_ms, tot_cpu, "cpu-ms")
    growth = lambda a: (a.rss1 - (a.rss0 if a.rss0 is not None else a.rss1))  # noqa: E731
    pos_growth = sum(max(0.0, growth(a)) for a in accs.values())
    used_delta = 0.0
    if len(sys_pre) >= 2:
        used_delta = sys_pre[0].data.get("mem_avail_mb", 0) - sys_pre[-1].data.get("mem_avail_mb", 0)
    rank("mem", growth, max(pos_growth, used_delta, 1e-9), "MB",
         lambda a: dict(rss_mb=round(a.rss1, 1), majflt=a.majflt), min_val=1.0)
    rank("sched", lambda a: a.sched_ms, sum(a.sched_ms for a in accs.values()), "ms-waiting")
    for dim in dims.values():
        for r in dim:
            r["comm"] = r["comm"] or comm_of.get(r["pid"], "?")

    # --- OOM kills in the window
    oom = []
    for e in events:
        if e.kind == Kind.OOM_KILL and t - history_s <= e.ts <= t + cfg.post_s:
            oom.append(dict(ts=e.ts, pid=e.pid, comm=e.comm or comm_of.get(e.pid, "?"),
                            rss_mb=e.data.get("rss_mb"), src=e.data.get("src", "")))

    primary, culprit = _pick_culprit(trig, dims, oom)
    headline = _headline(trig, cfg, primary, culprit, oom, dims)
    if culprit and _is_shared(dims.get(primary) or [], culprit):
        culprit["shared"] = True
    lim = _limitations(events, trig, cfg, history_s)
    conf = "none"
    if culprit:
        s = culprit["share"]
        conf = "high" if s >= 60 else "medium" if s >= 30 else "low"
        # samples are missing inside the attribution window: the numbers are less trustworthy
        if any(g["start"] + g["seconds"] > pre0 and g["start"] < t for g in lim["gaps"]):
            conf = {"high": "medium", "medium": "low"}.get(conf, conf)

    inc = dict(
        id=time_id(t), host=hostname(), os=_os_of(events),
        trigger=dict(trig.to_dict(), time=fmt_dt(t), label=RULES[trig.rule][1]),
        window=dict(pre_s=cfg.pre_s, post_s=cfg.post_s),
        headline=headline, confidence=conf, primary_dimension=primary,
        culprit=culprit, dimensions=dims, oom_kills=oom,
        timeline=_timeline(events, trig, cfg, dims, primary, culprit, oom, history_s),
        series=_series(events, t, history_s, cfg.post_s, dims, primary),
        limitations=lim,
        recorder=dict(events_analyzed=len(events),
                      sources=sorted({e.src for e in events if e.src})),
    )
    return inc


# ---------------------------------------------------------------------------
def time_id(t: float) -> str:
    import time
    return time.strftime("%Y%m%d-%H%M%S", time.localtime(t))


def _os_of(events: list[Event]) -> str:
    return events[0].os if events else "linux"


def _pick_culprit(trig: Trigger, dims, oom):
    cat = trig.category
    order = {"io": ["io"], "mem": ["mem"], "cpu": ["cpu"], "sched": ["cpu", "sched"],
             "stall": [], "manual": []}[cat]
    primary = None
    for name in order:
        if dims.get(name) and dims[name][0]["share"] >= 20 and _big_enough(name, dims[name][0]):
            primary = name
            break
    if primary is None:        # fall back to whichever resource has the clearest culprit
        best = [(dims[n][0]["share"], -i, n) for i, n in enumerate(_PREF)
                if dims.get(n) and _big_enough(n, dims[n][0])]
        if best:
            primary = max(best)[2]
    if primary is None:
        return None, None
    top = dims[primary][0]
    return primary, dict(pid=top["pid"], comm=top["comm"], dimension=primary,
                         share=top["share"], value=top["value"], unit=top["unit"],
                         count=top.get("count", 1))


def _big_enough(name: str, row: dict) -> bool:
    return row["value"] >= _MIN_ABS.get(name, 0.0)


_RES = {"io": "disk I/O", "cpu": "CPU time", "mem": "new memory"}


def _is_shared(rows: list[dict], c: dict) -> bool:
    """No single process dominates: top share under 50 % and the runner-up is close."""
    return len(rows) >= 2 and c["share"] < 50 and rows[1]["share"] >= 0.6 * c["share"]


def _headline(trig, cfg, primary, c, oom, dims=None) -> str:
    if not c:
        return (f"{RULES[trig.rule][1].capitalize()} detected; no single process stands out "
                f"in the {cfg.pre_s}s before the incident.")
    who = (f"{c['comm']} (pid {c['pid']})" if c.get("count", 1) == 1
           else f"{c['comm']} ({c['count']} processes)")
    what = _WHAT[trig.category]
    w = f"in the {cfg.pre_s} seconds before {what}"
    rows = (dims or {}).get(primary) or []
    if primary in _RES and _is_shared(rows, c):
        names = ", ".join(f"{r['comm']} ({r['share']:.0f}%)" for r in rows[:3] if r["share"] >= 10)
        s = f"No single process dominates: {names} together used most of the {_RES[primary]} {w}. The cause is shared."
        if oom:
            s += " The kernel OOM-killed " + ", ".join(sorted({f"{o['comm']} (pid {o['pid']})" for o in oom})) + "."
        return s
    if primary == "io":
        s = f"Process {who} caused {c['share']:.0f}% of disk I/O ({fmt_bytes(c['value'])}) {w}."
    elif primary == "cpu":
        s = f"Process {who} used {c['share']:.0f}% of all CPU time {w}."
    else:
        s = (f"Process {who} grew by {c['value']:.0f} MB "
             f"({c['share']:.0f}% of all new memory) {w}.")
    if oom:
        victims = ", ".join(sorted({f"{o['comm']} (pid {o['pid']})" for o in oom}))
        s += f" The kernel OOM-killed {victims}."
    return s


def _timeline(events, trig, cfg, dims, primary, culprit, oom, history_s):
    t = trig.ts
    lo, hi = t - history_s, t + cfg.post_s
    tl = []
    sysev = [e for e in events if e.kind == Kind.SYS_SAMPLE and lo <= e.ts <= hi]

    def onset(label, pred, sev):
        prev = False
        for e in sysev:
            now = bool(pred(e.data))
            if now and not prev:
                tl.append(dict(ts=e.ts, sev=sev, msg=label(e.data)))
                return
            prev = now

    c = cfg
    warn_mem = min(2 * c.mem_avail_pct_crit, c.mem_avail_pct_crit + 10)
    onset(lambda d: f"Available memory below {warn_mem:.0f}% ({d['mem_avail_pct']}%, {d['mem_avail_mb']:.0f} MB)",
          lambda d: d.get("mem_avail_pct", 100) <= warn_mem, "warn")
    onset(lambda d: f"Memory pressure rising (full={d['psi_mem_full']}%)",
          lambda d: (d.get("psi_mem_full") or 0) >= c.psi_mem_full_crit / 3, "warn")
    onset(lambda d: f"I/O pressure rising (full={d['psi_io_full']}%)",
          lambda d: (d.get("psi_io_full") or 0) >= c.psi_io_full_crit / 3, "warn")
    onset(lambda d: f"CPU pressure rising (some={d['psi_cpu_some']}%)",
          lambda d: (d.get("psi_cpu_some") or 0) >= c.psi_cpu_some_crit / 2, "warn")
    onset(lambda d: f"Swap activity {d['swap_io_ps']:.0f} pages/s",
          lambda d: (d.get("swap_io_ps") or 0) > 500, "warn")
    onset(lambda d: f"Major page-fault storm ({d['majflt_ps']:.0f}/s)",
          lambda d: (d.get("majflt_ps") or 0) > 1000, "warn")

    if culprit:
        pid, dim, cname = culprit["pid"], primary, culprit["comm"]
        tick_tot = {e.ts: e.data for e in sysev}
        same: dict[float, dict] = defaultdict(lambda: dict(io=0, cpu=0.0, rss=0.0))
        for e in events:
            if e.kind == Kind.PROC_SAMPLE and e.comm == cname and lo <= e.ts <= t:
                z = same[e.ts]
                z["io"] += e.data.get("rd_b", 0) + e.data.get("wr_b", 0)
                z["cpu"] += e.data.get("cpu_ms", 0.0)
                z["rss"] += e.data.get("rss_mb", 0.0)
        first_rss = next(iter(sorted(same.items())), (None, {"rss": 0}))[1]["rss"]
        for ts, z in sorted(same.items()):
            s_ = tick_tot.get(ts)
            if not s_:
                continue
            if dim == "io":
                tot = s_.get("proc_rd_b", 0) + s_.get("proc_wr_b", 0)
                hit = z["io"] > 1_000_000 and z["io"] >= 0.5 * tot
                msg = f"{cname} starts dominating disk I/O ({fmt_bytes(z['io'])}/tick)"
            elif dim == "cpu":
                hit = z["cpu"] > 200 and z["cpu"] >= 0.5 * s_.get("proc_cpu_ms", 0)
                msg = f"{cname} starts dominating CPU ({z['cpu']:.0f} ms/tick)"
            else:
                hit = z["rss"] - first_rss > 50
                msg = f"{cname} memory climbing ({z['rss']:.0f} MB RSS)"
            if hit:
                tl.append(dict(ts=ts, sev="culprit", msg=msg))
                break

    prev_ts = None
    for e in events:
        if not (lo <= e.ts <= hi):
            continue
        if prev_ts is not None and e.ts - prev_ts >= 3.0 and e.kind in (Kind.SYS_SAMPLE, Kind.HEARTBEAT):
            tl.append(dict(ts=e.ts, sev="crit", msg=f"No data for {e.ts - prev_ts:.1f}s - system or recorder was frozen"))
        if e.kind in (Kind.SYS_SAMPLE, Kind.HEARTBEAT):
            prev_ts = e.ts
    for o in oom:
        tl.append(dict(ts=o["ts"], sev="crit",
                       msg=f"Kernel OOM-killed {o['comm']} (pid {o['pid']})"
                           + (f", RSS {o['rss_mb']} MB" if o.get("rss_mb") else "")))
    tl.append(dict(ts=t, sev="crit", msg=f"TRIGGER: {RULES[trig.rule][1]} - {trig.detail}"))
    tl.sort(key=lambda x: x["ts"])
    for x in tl:
        x["rel"] = round(x["ts"] - t, 1)
    return tl


def _limitations(events, trig, cfg, history_s) -> dict:
    """What the reader should NOT over-trust: gaps, dropped events, thin history."""
    from .util import fmt_dt
    t = trig.ts
    lo, hi = t - history_s, t + cfg.post_s
    hb = [e for e in events if e.kind == Kind.HEARTBEAT and lo <= e.ts <= hi]
    def spread(key):
        v = [e.data.get(key, 0) for e in hb if e.data.get(key) is not None]
        return int(max(v) - min(v)) if v else 0
    ticks = [e.ts for e in events if e.kind == Kind.SYS_SAMPLE and lo <= e.ts <= hi]
    min_gap = max(3.0, 3 * cfg.interval)
    gaps = [dict(start=round(a, 3), start_time=fmt_dt(a), seconds=round(b - a, 1))
            for a, b in zip(ticks, ticks[1:]) if b - a >= min_gap]
    last = max((e.ts for e in events), default=None)
    sources = {e.src for e in events if e.src}
    notes = []
    if "procfs" in sources and "ebpf" not in sources:
        notes.append("eBPF was not active: scheduler delay comes from /proc schedstat and disk I/O from "
                     "/proc/<pid>/io; processes that lived less than one sampling tick can be missed.")
    sys_ev = [e for e in events if e.kind == Kind.SYS_SAMPLE]
    if sys_ev and all(e.data.get("psi_io_full") is None for e in sys_ev):
        notes.append("Kernel pressure-stall (PSI) data was unavailable; I/O stalls were judged from iowait.")
    pre_ticks = [x for x in ticks if t - cfg.pre_s < x <= t]
    if ticks and (min(ticks) > t - cfg.pre_s + 2 * cfg.interval):
        notes.append(f"Only {max(0.0, t - min(ticks)):.0f}s of history existed before the trigger "
                     f"(wanted {cfg.pre_s}s) - the recorder had just started.")
    if gaps:
        notes.append(f"{len(gaps)} gap(s) with no samples ({sum(g['seconds'] for g in gaps):.0f}s in total); "
                     "the system or the recorder was starved.")
    d = spread("dropped")
    if d:
        notes.append(f"{d} event(s) were dropped by the recorder under load; shares may be understated.")
    if trig.rule == "abrupt_end":
        notes.append("The recording stops at the last event time shown: nothing is known about what happened after it.")
    return dict(dropped_events=d, gaps=gaps, collector_errors=spread("collector_errors"),
                samples_in_pre_window=len(pre_ticks),
                last_event_ts=last, last_event_time=fmt_dt(last) if last else None, notes=notes)


def _series(events, t, history_s, post_s, dims, primary):
    lo, hi = t - history_s, t + post_s
    sys = [e for e in events if e.kind == Kind.SYS_SAMPLE and lo <= e.ts <= hi]
    xs = [round(e.ts - t, 2) for e in sys]

    def col(key):
        return [e.data.get(key) if e.data.get(key) is not None else 0 for e in sys]

    out = dict(t=xs, mem_avail_pct=col("mem_avail_pct"), cpu_pct=col("cpu_pct"),
               psi_io_full=col("psi_io_full"), psi_mem_full=col("psi_mem_full"),
               psi_cpu_some=col("psi_cpu_some"),
               io_mb_s=[round((e.data.get("proc_rd_b", 0) + e.data.get("proc_wr_b", 0))
                              / max(e.data.get("dt", 1), 1e-3) / 1e6, 2) for e in sys])
    # top-3 processes of the primary dimension, aligned to the sys ticks
    procs: dict[str, list[float]] = {}
    if primary and dims.get(primary):
        top = {r["pid"]: r["comm"] for r in dims[primary][:3]}
        by_ts: dict[float, dict[int, dict]] = defaultdict(dict)
        for e in events:
            if e.kind == Kind.PROC_SAMPLE and e.pid in top:
                by_ts[e.ts][e.pid] = e.data
        for pid, comm in top.items():
            vals = []
            for e in sys:
                d = by_ts.get(e.ts, {}).get(pid)
                dt = max(e.data.get("dt", 1), 1e-3)
                if d is None:
                    v = 0.0
                elif primary == "io":
                    v = (d.get("rd_b", 0) + d.get("wr_b", 0)) / dt / 1e6
                elif primary == "cpu":
                    v = d.get("cpu_ms", 0) / dt / 10.0          # % of one core
                else:
                    v = d.get("rss_mb", 0)
                vals.append(round(v, 2))
            procs[f"{comm} ({pid})"] = vals
    out["procs"] = procs
    out["procs_unit"] = {"io": "MB/s", "cpu": "% of one core", "mem": "MB RSS"}.get(primary or "", "")
    return out
