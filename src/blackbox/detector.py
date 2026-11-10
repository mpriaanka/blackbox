"""Incident detection. Pure function of the event stream (no OS calls), so the
same code runs live in the recorder and offline when replaying a disk log."""
from __future__ import annotations

from dataclasses import dataclass, asdict

from .config import Config
from .schema import ALL_PROCS, Event, Kind

# rule -> (category, human label)
RULES = {
    "mem_avail":   ("mem",   "available memory critically low"),
    "psi_mem":     ("mem",   "memory pressure (tasks stalled on reclaim)"),
    "psi_io":      ("io",    "I/O pressure (tasks stalled on disk)"),
    "iowait":      ("io",    "CPU stuck in I/O wait"),
    "psi_cpu":     ("cpu",   "CPU pressure (runnable tasks waiting for a CPU)"),
    "sched_delay": ("sched", "scheduling latency spike"),
    "stall":       ("stall", "system stall (recorder tick ran late)"),
    "oom_kill":    ("mem",   "kernel OOM kill"),
    "abrupt_end":  ("stall", "log ends abruptly (hang / crash / power loss)"),
    "manual":      ("manual", "manual snapshot requested by the user"),
}


@dataclass
class Trigger:
    ts: float
    rule: str
    category: str
    detail: str

    def to_dict(self) -> dict:
        return asdict(self)


class Detector:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self._streak: dict[str, int] = {}
        self._last_fire = float("-inf")
        self._last_oom = float("-inf")

    def feed(self, ev: Event) -> Trigger | None:
        c, d = self.cfg, ev.data
        if ev.kind == Kind.OOM_KILL:
            who = f"{ev.comm or '?'} (pid {ev.pid})"
            return self._fire(ev.ts, "oom_kill", f"kernel killed {who}")
        if ev.kind == Kind.HEARTBEAT:
            j = d.get("jitter_s", 0.0) or 0.0
            if j >= c.stall_jitter_s:
                return self._fire(ev.ts, "stall", f"recorder tick {j:.1f}s late")
            return None
        if ev.kind == Kind.SCHED_DELAY and ev.comm == ALL_PROCS:
            m = d.get("max_ms", 0.0) or 0.0
            return self._sustained(ev.ts, "sched_delay", m >= c.sched_delay_ms_crit,
                                   f"a task waited {m:.0f} ms for a CPU")
        if ev.kind != Kind.SYS_SAMPLE:
            return None

        trig = None
        avail = d.get("mem_avail_pct")
        hits = [
            ("mem_avail", avail is not None and avail <= c.mem_avail_pct_crit,
             f"only {avail}% memory available"),
            ("psi_mem", (d.get("psi_mem_full") or 0) >= c.psi_mem_full_crit,
             f"memory 'full' stall {d.get('psi_mem_full')}%"),
        ]
        if d.get("psi_io_full") is not None:
            hits.append(("psi_io", d["psi_io_full"] >= c.psi_io_full_crit,
                         f"I/O 'full' stall {d['psi_io_full']}%"))
        else:   # kernel without PSI
            hits.append(("iowait", (d.get("iowait_pct") or 0) >= c.iowait_pct_crit,
                         f"iowait {d.get('iowait_pct')}%"))
        hits.append(("psi_cpu", (d.get("psi_cpu_some") or 0) >= c.psi_cpu_some_crit,
                     f"CPU 'some' stall {d.get('psi_cpu_some')}%"))
        for rule, bad, detail in hits:
            t = self._sustained(ev.ts, rule, bad, detail)
            trig = trig or t
        return trig

    # ------------------------------------------------------------------
    def _sustained(self, ts: float, rule: str, bad: bool, detail: str) -> Trigger | None:
        n = self._streak.get(rule, 0) + 1 if bad else 0
        self._streak[rule] = n
        if bad and n >= self.cfg.sustain:
            return self._fire(ts, rule, detail)
        return None

    def _fire(self, ts: float, rule: str, detail: str) -> Trigger | None:
        if rule == "oom_kill":
            # an OOM kill always deserves its own report, even right after a
            # pressure report - it is the escalation of that very incident
            if ts - self._last_oom < self.cfg.cooldown_s:
                return None
            self._last_oom = ts
        elif ts - self._last_fire < self.cfg.cooldown_s:
            return None
        self._last_fire = ts
        self._streak.clear()
        return Trigger(ts=ts, rule=rule, category=RULES[rule][0], detail=detail)
