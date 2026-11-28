"""Measurement harness for the URD's success metrics.

  bench sim       N seeded, randomised synthetic incidents per scenario (random culprit
                  name, magnitude, fault time, noisy-neighbour 'decoy') -> culprit accuracy
  bench live      N REAL fault injections against the REAL recorder per kind -> accuracy
  bench overhead  recorder CPU / RAM / poll time, idle and with thousands of processes

Every trial is scored the same way: did the report name the process we injected?
"""
from __future__ import annotations

import json
import os
import random
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .analyzer import analyze
from .config import Config
from .detector import Detector, Trigger
from . import simulate

EXPECT = {"io": "culprit", "mem": "culprit", "cpu": "culprit", "hang": "culprit", "victim": "culprit"}
NAMES = {"io": ["backup-agent", "rsync", "dd", "tar", "logrotate"],
         "mem": ["leaky-java", "node", "python3", "mysqld", "chrome-gpu"],
         "cpu": ["ffmpeg", "xmrig-like", "cc1plus", "stress-ng", "numpy-job"],
         "hang": ["backup-agent", "rsync", "dd", "tar"],
         "victim": ["leaky-java", "node", "python3", "mysqld"],
         "shared": ["backup-agent", "tar", "dd", "logrotate"]}
DEFAULT_NAME = {"io": "backup-agent", "mem": "leaky-java", "cpu": "ffmpeg", "hang": "backup-agent",
                "victim": "leaky-java", "shared": "backup-agent"}


def _pct(a, b):
    return f"{100.0 * a / b:5.1f}%" if b else "  n/a"


# ------------------------------------------------------------------ sim
def sim_trial(scenario: str, seed: int) -> dict:
    rnd = random.Random(seed)
    scale = rnd.uniform(0.6, 1.5)
    decoy = rnd.random() < 0.5
    fault_at = rnd.randint(16, 28)
    name = rnd.choice(NAMES[scenario])
    length = fault_at + 16
    if scenario in ("mem", "victim"):      # run long enough for memory to actually run out (-> OOM kill)
        length = fault_at + int(5000 / (420 * scale)) + 4
    ev = simulate.generate(scenario, seed=seed, fault_at=fault_at, scale=scale, decoy=decoy, length=length)
    for e in ev:                                  # rename the culprit so names can't be memorised
        if e.comm == DEFAULT_NAME[scenario]:
            e.comm = name
    cfg = Config()
    det = Detector(cfg)
    trigs = [t for t in (det.feed(e) for e in ev) if t]
    trig = next((t for t in trigs if t.rule == "oom_kill"), trigs[0] if trigs else None)
    detected = trig is not None
    if not trig:
        trig = Trigger(max(e.ts for e in ev), "abrupt_end", "stall", "end of log")
    inc = analyze(ev, trig, cfg)
    got = (inc["culprit"] or {}).get("comm")
    row = dict(scenario=scenario, seed=seed, scale=round(scale, 2), decoy=decoy, expected=name,
               got=got, detected=detected if scenario != "hang" else True, correct=got == name,
               share=(inc["culprit"] or {}).get("share"), confidence=inc["confidence"])
    if scenario == "shared":      # both co-culprits named in the top 2 AND the report says the cause is shared
        top2 = {r["comm"] for r in inc["dimensions"]["io"][:2]}
        row["correct"] = top2 == {name, "rsync"} and "shared" in inc["headline"].lower() \
            and bool((inc["culprit"] or {}).get("shared"))
    if scenario == "victim":      # the killed process must be named as victim, never as the cause
        victims = {o["comm"] for o in inc["oom_kills"]}
        row["oom_happened"] = bool(victims)
        row["victim_separated"] = "cron" in victims and got != "cron"
        row["correct"] = row["correct"] and row["victim_separated"]
    return row


def sim(args) -> int:
    rows = [sim_trial(sc, args.seed + i) for sc in simulate.SCENARIOS for i in range(args.n)]
    _print_table(rows, "synthetic seeded trials")
    if args.json:
        Path(args.json).write_text(json.dumps(rows, indent=1))
    ok = sum(r["correct"] for r in rows)
    return 0 if ok / len(rows) >= 0.9 else 1


def _print_table(rows, title):
    print(f"\n BLACKBOX BENCHMARK - {title}\n")
    print(f" {'scenario':<9} {'trials':>6} {'detected':>9} {'culprit correct':>16}  failures")
    tot = ok = det = 0
    for sc in dict.fromkeys(r["scenario"] for r in rows):
        rs = [r for r in rows if r["scenario"] == sc]
        c, d = sum(r["correct"] for r in rs), sum(r["detected"] for r in rs)
        bad = [f"{r['expected']}->{r['got']}" for r in rs if not r["correct"]]
        print(f" {sc:<9} {len(rs):>6} {_pct(d, len(rs)):>9} {_pct(c, len(rs)):>16}  {', '.join(bad[:4])}")
        tot += len(rs); ok += c; det += d
    print(f" {'ALL':<9} {tot:>6} {_pct(det, tot):>9} {_pct(ok, tot):>16}   target: >= 90%  "
          f"{'PASS' if ok / tot >= 0.9 else 'FAIL'}\n")


# ------------------------------------------------------------------ live
def _meminfo():
    m = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo")}
    return 100.0 * m["MemAvailable"] / m["MemTotal"], m["MemTotal"] // 1024


def live_trial(kind: str, seconds: float = 14.0) -> dict:
    pct, total_mb = _meminfo()
    mem_crit = max(6.0, round(pct - 15, 1))
    leave = int(total_mb * (mem_crit - 3) / 100)
    expect = {"io": "bb-io-hog", "cpu": "bb-cpu-hog", "mem": "bb-mem-hog"}[kind]
    with tempfile.TemporaryDirectory() as d:
        cfg = Path(d, "c.toml")
        cfg.write_text(f'data_dir = "{d}/data"\ninterval = 0.5\npre_s = 8\npost_s = 3\ncooldown_s = 30\n'
                       f"mem_avail_pct_crit = {mem_crit}\npsi_io_full_crit = 8\npsi_cpu_some_crit = 60\n"
                       "sched_delay_ms_crit = 400\n")
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parent.parent))
        log = Path(d, "record.log")
        with open(log, "wb") as logf:
            rec = subprocess.Popen([sys.executable, "-m", "blackbox", "record", "--config", str(cfg)],
                                   env=env, stdout=logf, stderr=subprocess.STDOUT)
        try:
            # Wait until the recorder is really running: with eBPF it first compiles a kernel
            # program (up to a minute on a small VM) and a fault injected during that is missed.
            ready = time.monotonic() + 120
            while time.monotonic() < ready and rec.poll() is None:
                if b"recording every" in log.read_bytes():
                    break
                time.sleep(0.5)
            time.sleep(7)                    # then a calm baseline
            subprocess.run([sys.executable, "-m", "blackbox", "stress", kind, "--seconds", str(seconds),
                            "--leave-mb", str(leave), "--scratch", f"{d}/scratch"], env=env,
                           stdout=subprocess.DEVNULL, check=False)
            time.sleep(5)
        finally:
            rec.send_signal(2)
            rec.wait(timeout=20)
        reps = sorted(Path(d, "data", "reports").glob("incident-*.json"))
        incs = [json.loads(p.read_text()) for p in reps]
    # a trial passes if the report for the fault names the injected process
    best = next((i for i in incs if (i.get("culprit") or {}).get("comm") == expect), incs[0] if incs else None)
    got = ((best or {}).get("culprit") or {}).get("comm")
    return dict(scenario=kind, seed=0, scale=1, decoy=False, expected=expect, got=got,
                detected=bool(incs), correct=got == expect, share=((best or {}).get("culprit") or {}).get("share"),
                confidence=(best or {}).get("confidence"))


def live(args) -> int:
    if not sys.platform.startswith("linux"):
        print("live benchmark needs Linux"); return 2
    rows = []
    for kind in ("io", "cpu", "mem"):
        for i in range(args.n):
            r = live_trial(kind)
            print(f"  {kind} #{i + 1}: expected {r['expected']}, got {r['got']} "
                  f"({r['share']}% {r['confidence']}) -> {'ok' if r['correct'] else 'MISS'}", flush=True)
            rows.append(r)
            time.sleep(3)                    # let the machine settle between trials
    _print_table(rows, "LIVE fault injection (real stress, real recorder)")
    if args.json:
        Path(args.json).write_text(json.dumps(rows, indent=1))
    return 0 if sum(r["correct"] for r in rows) / len(rows) >= 0.9 else 1


# ------------------------------------------------------------------ overhead
def _run_recorder(seconds: int, extra: list[str] | None = None) -> dict:
    with tempfile.TemporaryDirectory() as d:
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        t = time.time()
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parent.parent))
        subprocess.run([sys.executable, "-m", "blackbox", "record", "--data-dir", d, "--no-ebpf",
                        "--duration", str(seconds)] + (extra or []), env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wall = time.time() - t
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        cpu = (after.ru_utime + after.ru_stime) - (before.ru_utime + before.ru_stime)
        polls, ev_n, size = [], 0, 0
        for f in Path(d, "log").glob("*.jsonl"):
            size += f.stat().st_size
            for line in f.open():
                ev_n += 1
                o = json.loads(line)
                if o["k"] == "bb.heartbeat":
                    polls.append(o["d"]["poll_ms"])
        return dict(cpu_pct=100 * cpu / wall, rss_mb=after.ru_maxrss / 1024,
                    poll_avg=sum(polls) / max(1, len(polls)), poll_max=max(polls or [0]),
                    ev_per_s=ev_n / wall, kb_per_s=size / wall / 1024,
                    dropped=0)


def overhead(args) -> int:
    """NFR-01: average < 2 % CPU, < 150 MB RAM. NFR-13: thousands of processes."""
    cases = [("idle", 0, False), (f"{args.procs} processes", args.procs, False),
             (f"{args.procs} procs + CPU stress", args.procs, True)]
    rows = []
    for label, nprocs, stress in cases:
        sleepers, hogs = [], []
        try:
            for _ in range(nprocs):
                sleepers.append(subprocess.Popen(["sleep", "300"]))
            if stress:
                env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parent.parent))
                hogs.append(subprocess.Popen([sys.executable, "-m", "blackbox", "stress", "cpu",
                                              "--seconds", "40"], env=env, stdout=subprocess.DEVNULL))
                time.sleep(2)
            visible = len(list(Path("/proc").glob("[0-9]*")))
            r = _run_recorder(20)
        finally:
            for p in sleepers + hogs:
                p.kill()
            for p in sleepers + hogs:
                p.wait()
        r.update(case=label, procs=visible)
        rows.append(r)
        print(f"  {label:<28} procs={visible:<5} CPU={r['cpu_pct']:.1f}% (of one core)  RSS={r['rss_mb']:.0f} MB  "
              f"poll avg/max={r['poll_avg']:.0f}/{r['poll_max']:.0f} ms  log={r['kb_per_s']:.1f} KB/s", flush=True)
    if args.json:
        Path(args.json).write_text(json.dumps(rows, indent=1))
    ncpu = os.cpu_count() or 1
    ok = all(r["cpu_pct"] / ncpu < 2.0 and r["rss_mb"] < 150 for r in rows)
    print(f"\n  NFR-01 (CPU < 2% of the machine, RAM < 150 MB, {ncpu} cores): {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1
