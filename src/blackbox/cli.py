"""blackbox - command line entry point."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .config import Config

SYSTEM_CONFIG = "/etc/blackbox.toml"


def _default_data_dir() -> str | None:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return str(Path.home() / ".local" / "share" / "blackbox")
    return None


def _cfg(a) -> Config:
    over = dict(data_dir=getattr(a, "data_dir", None) or None)
    for k in ("interval", "pre_s", "post_s"):
        over[k] = getattr(a, k, None)
    if getattr(a, "no_ebpf", False):
        over["use_ebpf"] = False
    path = getattr(a, "config", None)
    if not path and os.path.exists(SYSTEM_CONFIG):      # installed as a service: same settings everywhere
        path = SYSTEM_CONFIG
    cfg = Config.load(path, **over)
    if not over.get("data_dir") and cfg.data_dir == Config().data_dir:
        cfg.data_dir = _default_data_dir() or cfg.data_dir
    return cfg


def _find_incident(rdir: str, ident: str) -> dict | None:
    """`ident` = full id, unique prefix/suffix (e.g. the time part), 'latest', or a .json path."""
    if os.path.isfile(ident):
        return json.load(open(ident, encoding="utf-8"))
    files = sorted(Path(rdir).glob("incident-*.json"))
    if ident == "latest":
        hit = files[-1:] 
    else:
        hit = [f for f in files if ident in f.stem]
    if len(hit) != 1:
        print(f"{'no incident' if not hit else 'ambiguous id, matches:'} {ident!r}", file=sys.stderr)
        for f in hit:
            print("  ", f.stem.removeprefix("incident-"), file=sys.stderr)
        return None
    return json.load(open(hit[0], encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="blackbox", description="OS incident flight recorder")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--config", help="TOML/JSON config file (default: /etc/blackbox.toml if present)")
        sp.add_argument("--data-dir", help="where the ring log and reports live")

    r = sub.add_parser("record", help="run the flight recorder")
    common(r)
    r.add_argument("--interval", type=float); r.add_argument("--pre-s", dest="pre_s", type=int)
    r.add_argument("--post-s", dest="post_s", type=int)
    r.add_argument("--no-ebpf", action="store_true", help="procfs/PSI only")
    r.add_argument("--duration", type=float, help="stop after N seconds")
    r.add_argument("-v", "--verbose", action="store_true")

    an = sub.add_parser("analyze", help="post-mortem analysis of the on-disk log (or a copied recording)")
    common(an)
    an.add_argument("--at", type=float, help="unix time; analyse the incident closest to it")
    an.add_argument("--pre-s", dest="pre_s", type=int)
    an.add_argument("--events", help="analyse a *.events.jsonl recording copied from another machine")

    sn = sub.add_parser("snapshot", help="manually capture an incident from the most recent recording")
    common(sn)

    ls = sub.add_parser("list", help="list saved incidents")
    common(ls)

    rp = sub.add_parser("report", help="show the report of a saved incident")
    common(rp)
    rp.add_argument("id", nargs="?", default="latest", help="incident id, unique part of it, or 'latest'")
    rp.add_argument("--format", choices=["text", "html", "json"], default="text")
    rp.add_argument("--out", help="write to this file instead of stdout")

    pr = sub.add_parser("prune", help="delete saved incidents older than retention_days")
    common(pr)

    va = sub.add_parser("validate", help="check a recording (*.jsonl) or report (*.json) against the schema")
    va.add_argument("file")

    sm = sub.add_parser("simulate", help="run a synthetic incident through the real pipeline")
    sm.add_argument("scenario", choices=["io", "mem", "cpu", "hang", "victim", "shared"])
    sm.add_argument("--out", default="./sample-reports")

    st = sub.add_parser("stress", help="generate real, bounded load for a live demo")
    st.add_argument("kind", choices=["io", "mem", "cpu"])
    st.add_argument("--seconds", type=float, default=20)
    st.add_argument("--leave-mb", type=int, default=400, help="mem: keep this much RAM free")
    st.add_argument("--scratch", default=None)
    st.add_argument("--workers", type=int, default=None,
                    help="cpu: number of busy processes (default: 2 per core)")

    bn = sub.add_parser("bench", help="measure accuracy (seeded trials) and overhead")
    bn.add_argument("mode", choices=["sim", "live", "overhead"])
    bn.add_argument("--n", type=int, default=20, help="trials per scenario")
    bn.add_argument("--seed", type=int, default=1000)
    bn.add_argument("--procs", type=int, default=2000, help="overhead: number of idle processes to spawn")
    bn.add_argument("--json", help="also write the results to this file")

    sv = sub.add_parser("serve", help="browse reports in a local web page")
    common(sv)
    sv.add_argument("--host", default="127.0.0.1"); sv.add_argument("--port", type=int, default=8470)
    sv.add_argument("--dir", help="reports directory (default: <data-dir>/reports)")

    d = sub.add_parser("doctor", help="check what this machine supports")
    common(d)

    a = p.parse_args(argv)

    # ---- commands that need no configuration -------------------------------
    if a.cmd == "simulate":
        from .report import to_text
        from .simulate import run
        inc = run(a.scenario, a.out)
        print(to_text(inc))
        print("files:", *inc["_paths"].values(), sep="\n  ")
        return 0
    if a.cmd == "stress":
        from .stress import run
        cfg = Config.load(None)
        scratch = a.scratch or str(Path(_default_data_dir() or cfg.data_dir) / "stress")
        print(f"[blackbox] stress {a.kind} for {a.seconds}s")
        run(a.kind, a.seconds, scratch, a.leave_mb, a.workers)
        return 0
    if a.cmd == "validate":
        from .validate import validate_file
        n, errs = validate_file(a.file)
        for e in errs:
            print("  ", e)
        print(f"{a.file}: {n} record(s) checked, {len(errs)} problem(s)")
        return 1 if errs else 0

    if a.cmd == "bench":
        from . import bench
        return {"sim": bench.sim, "live": bench.live, "overhead": bench.overhead}[a.mode](a)

    cfg = _cfg(a)
    from .recorder import (analyze_events, analyze_log, prune_reports, reports_dir, snapshot)
    from .report import to_html, to_text, write_all

    if a.cmd == "doctor":
        from .doctor import run
        return run(cfg)
    if a.cmd == "record":
        from .doctor import preflight
        fatal, warn = preflight(cfg)
        for w in warn:
            print(f"[blackbox] warning: {w}", file=sys.stderr)
        if fatal:
            for f in fatal:
                print(f"[blackbox] cannot start: {f}", file=sys.stderr)
            return 3
        from .recorder import Recorder
        Recorder(cfg, verbose=a.verbose).run(a.duration)
        return 0
    if a.cmd == "analyze":
        if a.events:
            from .ring import DiskLog  # noqa: F401  (same reader semantics: tolerate torn lines)
            from .schema import Event
            evs = []
            with open(a.events, encoding="utf-8", errors="replace") as f:
                for line in f:
                    try:
                        evs.append(Event.from_json(line))
                    except (ValueError, KeyError):
                        pass
            res = analyze_events(cfg, evs, a.at, detect_abrupt=False, with_events=True)
        else:
            res = analyze_log(cfg, a.at, with_events=True)
        if not res:
            print("no incidents found in", a.events or cfg.data_dir)
            return 1
        for inc, evs in res:
            print(to_text(inc))
            print("saved:", write_all(inc, reports_dir(cfg), evs)["html"], "\n")
        return 0
    if a.cmd == "snapshot":
        res = snapshot(cfg)
        if not res:
            print(f"nothing recorded yet in {cfg.data_dir} - is `blackbox record` running?")
            return 1
        inc, evs = res
        print(to_text(inc))
        print("saved:", write_all(inc, reports_dir(cfg), evs)["html"])
        return 0
    if a.cmd == "list":
        rows = []
        for f in sorted(Path(reports_dir(cfg)).glob("incident-*.json"), reverse=True):
            try:
                inc = json.load(open(f, encoding="utf-8"))
                c = inc.get("culprit") or {}
                rows.append((inc["id"], inc["trigger"]["time"], inc["trigger"]["rule"],
                             f"{c.get('comm', '-')} {c.get('share', 0):.0f}% {c.get('dimension', '')}".strip()))
            except (OSError, ValueError, KeyError):
                continue
        if not rows:
            print("no saved incidents in", reports_dir(cfg))
            return 0
        print(f"{'ID':<24} {'TIME':<20} {'TRIGGER':<12} CULPRIT")
        for r in rows:
            print(f"{r[0]:<24} {r[1]:<20} {r[2]:<12} {r[3]}")
        return 0
    if a.cmd == "report":
        inc = _find_incident(reports_dir(cfg), a.id)
        if not inc:
            return 1
        body = {"text": to_text, "html": to_html, "json": lambda i: json.dumps(i, indent=2)}[a.format](inc)
        if a.out:
            Path(a.out).write_text(body, encoding="utf-8")
            print("wrote", a.out)
        else:
            print(body)
        return 0
    if a.cmd == "prune":
        print(f"removed {prune_reports(cfg)} file(s) older than {cfg.retention_days} day(s)")
        return 0
    if a.cmd == "serve":
        from .serve import serve
        serve(a.dir or reports_dir(cfg), a.host, a.port)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
