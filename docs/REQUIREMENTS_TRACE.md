# Requirements traceability (User Requirements Document v0.1 -> implementation)

Status: **Met** = implemented and covered by a test or live run. **Partial** = see note. **Open** = not done.

| ID | Pri | Status | Where / how verified |
|----|-----|--------|----------------------|
| FR-01 scheduling delay per process | Must | Met (procfs); eBPF path untested | `collectors/procfs.py` (schedstat), `bpf/blackbox.c`; live CPU demo |
| FR-02 memory pressure >= 1/s | Must | Met | sys.sample + proc.sample every tick; live memory demo |
| FR-03 disk I/O per process | Must | Partial | bytes read/written per process; ops + latency per process only via eBPF (untested), system-wide from diskstats |
| FR-04 rolling buffer, configurable | Must | Met | `ring.py`; default 180 s RAM + 40 MB disk; tests `test_memring_expires`, `test_disklog_...rotates` |
| FR-05 survive hang, lose <= 5 s | Must | Met for process kill, not yet for power cut | flush every tick, fsync every 2 s; `kill -9` test: last event 0.36 s before kill |
| FR-06 event fields | Must | Met | `schema.py`; `blackbox validate` |
| FR-07 OOM kill detected <= 10 s | Must | Met (kmsg, 1 s poll); only simulated in tests | `procfs._oom`, `detector.py` |
| FR-08 hang detection, configurable | Must | Met | PSI, sched delay, tick jitter, abrupt end; `config.py` |
| FR-09 preserve window before/after | Must | Met | each incident saves `*.events.jsonl` (60 s + pre + post) next to its report |
| FR-10 manual snapshot | Should | Met | `blackbox snapshot`; `test_manual_snapshot` |
| FR-11 configurable thresholds | Should | Met | `/etc/blackbox.toml` or `--config` |
| FR-12 timeline | Must | Met | `analyzer._timeline` |
| FR-13 culprit + share | Must | Met | `bench live`: 9/9 correct (re-run after optimisation: 9/9); `bench sim`: 300/300 - see `docs/BENCHMARK.md` |
| FR-14 one-sentence summary first | Must | Met | `report.py` |
| FR-15 limitations (gaps, drops, last event) | Should | Met | report "Limitations" section; `test_limitations_...` |
| FR-16 text/HTML + JSON, schema | Should | Met | `schemas/incident.schema.json`, `blackbox validate` |
| FR-17 victim vs cause | Should | Met | `victim` scenario (50 seeded trials 50/50) + `test_victim_is_not_blamed_for_the_pressure` |
| FR-18 chart | Could | Met | inline SVG charts in HTML |
| FR-19 kernel check at start-up | Must | Met | `doctor.preflight`; exits code 3 with message; `test_preflight_...` |
| FR-20 documented versioned format | Must | Met | `schema.py` (v1) + `schemas/event.schema.json` |
| FR-21 analyse copied recording | Should | Met | `blackbox analyze --events FILE`; `test_recording_copied_...` |
| FR-22 boot service | Must | Met | `packaging/blackbox.service` (verified with `systemd-analyze`), `scripts/install.sh`; not booted on a real VM yet |
| FR-23 list + report any incident | Should | Met | `blackbox list`, `blackbox report <id>` |
| FR-24 retention | Could | Met | `retention_days`, hourly + `blackbox prune`; `test_retention_...` |
| FR-25 live dashboard | Won't | n/a | only a static, read-only report browser (`serve`) |
| NFR-01 overhead | | Met on this VM | idle 0.5 %, 2,066 processes 2.9 % of one core (1.5 % of the 2-core machine), 19 MB RSS, also with CPU stress; service caps MemoryMax=150M, CPUQuota=10% |
| NFR-02 report < 30 s | | Met | milliseconds on a 40 MB-scale log |
| NFR-03 never worsen incident | | Met | bounded writer queue, drops counted (`dropped` in heartbeat -> report) |
| NFR-04 auto-restart | | Met (unit) | `Restart=always RestartSec=5` |
| NFR-05 timestamps within 10 ms | | Met | one timestamp per tick for all events |
| NFR-06/07 admin-only | | Met | log 0700/0600, reports 0750/0640 (`test_incident_files_private...`); service UMask=0027 |
| NFR-08 privacy | | Met | no cmdline, files or network data collected |
| NFR-09 retention | | Met | see FR-24 |
| NFR-10 15-minute install | | Untested | README + `scripts/install.sh` |
| NFR-11 wording for non-experts | | Untested | needs 5 readers |
| NFR-12 supported systems | | Open | decision needed; minimum kernel 4.15 enforced; Python >= 3.10 (3.11 for TOML, `tomli` fallback) |
| NFR-13 2,000 procs / 10k ev/s | | Partial | 2,000+ processes measured (poll 26 ms avg, 74 ms under CPU stress); 10k events/s not measured (needs eBPF) |
| NFR-14 truncated recording | | Met | `test_disklog_survives_torn_line...`, `validate` reports torn lines |
