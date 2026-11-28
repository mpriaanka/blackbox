"""The recorder loop: sample -> ring + disk log -> detect -> analyze -> report.

Black-box property: the disk log is written continuously, so even if the
machine hangs and is power-cycled, `blackbox analyze` can rebuild the timeline
afterwards. On the next start the recorder notices the previous run never
logged a clean 'stop' and produces a post-mortem report automatically."""
from __future__ import annotations

import os
import signal
import sys
import time
from pathlib import Path

from . import __version__
from .analyzer import analyze
from .collectors import default_collectors
from .config import Config
from .detector import Detector, Trigger
from .report import write_all, to_text
from .ring import DiskLog, MemRing
from .schema import Event, Kind


def reports_dir(cfg: Config) -> str:
    return str(Path(cfg.data_dir) / "reports")


def window_events(events: list[Event], trig: Trigger, cfg: Config) -> list[Event]:
    """The raw events saved next to a report: 60 s of history + pre window + aftermath."""
    return [e for e in events if trig.ts - 60 - cfg.pre_s <= e.ts <= trig.ts + cfg.post_s]


def analyze_log(cfg: Config, at: float | None = None, with_events: bool = False,
                min_silence: float | None = None):
    """Offline analysis of the on-disk log (post-mortem)."""
    events = sorted(DiskLog.read_events(cfg.data_dir), key=lambda e: e.ts)
    return analyze_events(cfg, events, at, detect_abrupt=True, with_events=with_events,
                          min_silence=min_silence)


def analyze_events(cfg: Config, events: list[Event], at: float | None = None,
                   detect_abrupt: bool = True, with_events: bool = False,
                   min_silence: float | None = None):
    """Replay the detector over `events` (from the disk log, or from a recording
    copied from another machine) and analyse each incident found. If the log
    stops abruptly with no trigger, that is reported instead."""
    events = sorted(events, key=lambda e: e.ts)
    if not events:
        return []
    det, trigs = Detector(cfg), []
    for e in events:
        t = det.feed(e)
        if t:
            trigs.append(t)
    clean = any(e.kind == Kind.LIFECYCLE and e.data.get("state") == "stop" for e in events[-3:])
    # `min_silence`: how long the log must have been quiet before we call it abrupt. A live
    # `analyze` needs a margin (the recorder may just be between ticks); at recorder start-up we
    # already KNOW the previous run died, so the caller passes 0.
    silence = 3 * max(cfg.interval, 1.0) if min_silence is None else min_silence
    if detect_abrupt and not clean and (time.time() - events[-1].ts) >= silence:
        last = events[-1]
        if not trigs or last.ts - trigs[-1].ts > cfg.post_s:
            trigs.append(Trigger(last.ts, "abrupt_end", "stall",
                                 "last sample before recording stopped abruptly"))
    if at is not None:
        trigs = sorted(trigs, key=lambda t: abs(t.ts - at))[:1]
    out = [analyze(events, t, cfg) for t in trigs]
    return list(zip(out, [window_events(events, t, cfg) for t in trigs])) if with_events else out


def prune_reports(cfg: Config) -> int:
    """Delete saved incidents older than retention_days (NFR-09). Returns files removed."""
    if cfg.retention_days <= 0:
        return 0
    cutoff = time.time() - cfg.retention_days * 86400
    n = 0
    for p in Path(reports_dir(cfg)).glob("incident-*"):
        try:
            if p.is_file() and p.stat().st_mtime < cutoff:
                p.unlink(); n += 1
        except OSError:
            pass
    return n


def snapshot(cfg: Config) -> tuple[dict, list[Event]] | None:
    """Manual incident (FR-10): analyse the most recent recorded window right now."""
    events = sorted(DiskLog.read_events(cfg.data_dir), key=lambda e: e.ts)
    if not events:
        return None
    trig = Trigger(events[-1].ts, "manual", "manual", "snapshot requested with `blackbox snapshot`")
    return analyze(events, trig, cfg), window_events(events, trig, cfg)


class Recorder:
    def __init__(self, cfg: Config, verbose: bool = False):
        self.cfg, self.verbose = cfg, verbose
        self.ring = MemRing(cfg.ring_seconds)
        self.det = Detector(cfg)
        self.log = DiskLog(cfg.data_dir, cfg.segment_bytes, cfg.max_segments)
        self.pending: list[Trigger] = []
        self.reports: list[dict] = []
        self._stop = False
        self._collector_errors = 0
        self._last_prune = 0.0

    def _say(self, msg: str) -> None:
        print(f"[blackbox] {msg}", file=sys.stderr, flush=True)

    def _postmortem(self) -> None:
        prior = list(DiskLog.read_events(self.cfg.data_dir))
        if not prior:
            return
        life = [e for e in prior if e.kind == Kind.LIFECYCLE]
        if life and life[-1].data.get("state") == "start":
            self._say("previous run ended without a clean stop - building post-mortem")
            for inc, evs in analyze_log(self.cfg, with_events=True, min_silence=0):
                self._emit(inc, prefix="postmortem", events=evs)

    def _emit(self, inc: dict, prefix: str = "live", events: list[Event] | None = None) -> None:
        paths = write_all(inc, reports_dir(self.cfg), events)
        self.reports.append(inc)
        print("\n" + to_text(inc), flush=True)
        self._say(f"{prefix} report written: {paths['html']}")

    def run(self, duration: float | None = None) -> None:
        cfg = self.cfg
        Path(cfg.data_dir).mkdir(parents=True, exist_ok=True, mode=0o700)
        self._postmortem()
        collectors, notes = default_collectors(cfg)
        for n in notes:
            self._say(n)
        if cfg.mlock:
            self._mlock()
        self._raise_priority()
        for s in (signal.SIGINT, signal.SIGTERM):
            signal.signal(s, lambda *_: setattr(self, "_stop", True))
        self.log.start()
        boot = ""
        try:
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        except OSError:
            pass
        self._push([Event(time.time(), Kind.LIFECYCLE, data=dict(state="start", version=__version__,
                                                                  boot_id=boot), src="recorder")])
        self._say(f"recording every {cfg.interval}s to {cfg.data_dir} "
                  f"(ring {cfg.ring_seconds}s, pre={cfg.pre_s}s post={cfg.post_s}s). Ctrl-C to stop.")
        start = time.monotonic()
        nxt = start
        try:
            while not self._stop and (duration is None or time.monotonic() - start < duration):
                nxt += cfg.interval
                delay = nxt - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
                late = max(0.0, -delay)
                if late > cfg.interval * 5:
                    nxt = time.monotonic()           # don't try to catch up after a stall
                t0 = time.monotonic()
                now = time.time()
                events: list[Event] = []
                for c in collectors:
                    try:
                        events.extend(c.poll(now))
                    except Exception as exc:         # a broken collector must never kill the recorder
                        self._collector_errors += 1
                        self._say(f"collector {c.name} error: {exc!r}")
                events.append(Event(now, Kind.HEARTBEAT, src="recorder",
                                    data=dict(jitter_s=round(late, 3),
                                              poll_ms=round((time.monotonic() - t0) * 1000, 1),
                                              dropped=self.log.dropped,
                                              collector_errors=self._collector_errors)))
                self._push(events)
                for e in events:
                    trig = self.det.feed(e)
                    if trig:
                        self._say(f"INCIDENT: {trig.rule} - {trig.detail}; capturing {cfg.post_s}s aftermath")
                        self.pending.append(trig)
                if self.verbose:
                    s = next((e.data for e in events if e.kind == Kind.SYS_SAMPLE), {})
                    self._say(f"cpu={s.get('cpu_pct')}% mem_avail={s.get('mem_avail_pct')}% "
                              f"psi_io={s.get('psi_io_full')} psi_mem={s.get('psi_mem_full')} "
                              f"poll={events[-1].data['poll_ms']}ms")
                self._flush_pending(now)
                if time.monotonic() - self._last_prune > 3600:
                    self._last_prune = time.monotonic()
                    removed = prune_reports(cfg)
                    if removed:
                        self._say(f"retention: removed {removed} old incident file(s)")
        finally:
            self._flush_pending(float("inf"))
            self._push([Event(time.time(), Kind.LIFECYCLE, data=dict(state="stop"), src="recorder")])
            self.log.close()
            for c in collectors:
                getattr(c, "close", lambda: None)()
            self._say("stopped cleanly")

    def _push(self, events: list[Event]) -> None:
        self.ring.extend(events)
        self.log.write(events)

    def _flush_pending(self, now: float) -> None:
        keep = []
        for trig in self.pending:
            if now >= trig.ts + self.cfg.post_s:
                evs = self.ring.window(trig.ts - 60 - self.cfg.pre_s, trig.ts + self.cfg.post_s)
                self._emit(analyze(evs, trig, self.cfg), events=evs)
            else:
                keep.append(trig)
        self.pending = keep

    def _raise_priority(self) -> None:
        """As root, run slightly ahead of ordinary load so a CPU hog cannot starve the recorder."""
        try:
            os.setpriority(os.PRIO_PROCESS, 0, -10)
        except (OSError, AttributeError):
            pass                              # not root / not supported: keep default priority

    @staticmethod
    def _mlock() -> None:
        try:
            import ctypes
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.mlockall(3) != 0:                # MCL_CURRENT | MCL_FUTURE
                raise OSError(ctypes.get_errno(), "mlockall failed")
        except Exception as exc:
            print(f"[blackbox] mlock failed: {exc}", file=sys.stderr)
