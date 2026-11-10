"""Runtime configuration. Every threshold has a sane default; a TOML (or JSON)
file may override any of them."""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass, fields


@dataclass
class Config:
    # --- recording ---------------------------------------------------------
    data_dir: str = "/var/lib/blackbox"
    interval: float = 1.0          # sampling period, seconds
    ring_seconds: int = 180        # in-memory rolling window
    segment_bytes: int = 1_000_000 # one on-disk log segment
    max_segments: int = 40         # disk ring size = segment_bytes * max_segments
    top_n: int = 10                # processes recorded per tick per dimension
    use_ebpf: bool = True
    mlock: bool = False            # mlockall() the recorder so it can't be swapped
    retention_days: int = 7        # delete saved incident reports older than this (0 = keep forever)

    # --- incident handling -------------------------------------------------
    pre_s: int = 10                # window BEFORE the trigger used for blame
    post_s: int = 5                # aftermath captured after the trigger
    cooldown_s: int = 45           # min gap between two reports
    sustain: int = 2               # consecutive bad samples before we trigger

    # --- trigger thresholds -----------------------------------------------
    mem_avail_pct_crit: float = 5.0
    psi_mem_full_crit: float = 10.0
    psi_io_full_crit: float = 30.0
    psi_cpu_some_crit: float = 85.0
    iowait_pct_crit: float = 60.0      # fallback when PSI is unavailable
    sched_delay_ms_crit: float = 500.0
    stall_jitter_s: float = 3.0        # recorder tick this late => system stall

    @classmethod
    def load(cls, path: str | None = None, **overrides) -> "Config":
        cfg = cls()
        raw: dict = {}
        if path:
            if path.endswith(".json"):
                with open(path, encoding="utf-8") as f:
                    raw = json.load(f)
            else:
                try:
                    import tomllib  # Python 3.11+
                except ImportError:
                    try:
                        import tomli as tomllib  # pip install tomli (Python 3.10)
                    except ImportError:
                        raise SystemExit("TOML config needs Python 3.11+ (or `pip install tomli`). "
                                         "Alternatively use a .json config file.")
                with open(path, "rb") as f:
                    raw = tomllib.load(f)
        raw.update({k: v for k, v in overrides.items() if v is not None})
        known = {f.name: f for f in fields(cls)}
        for key, val in raw.items():
            if key not in known:
                print(f"[blackbox] warning: unknown config key {key!r} ignored",
                      file=sys.stderr)
                continue
            setattr(cfg, key, type(getattr(cfg, key))(val))
        return cfg
