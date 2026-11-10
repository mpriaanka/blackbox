# BlackBox — a cross-platform OS incident flight recorder

When a machine freezes or the kernel OOM-kills something, `top` only shows *now*.
BlackBox keeps a rolling recording of CPU scheduling delay, memory pressure and disk I/O,
detects the incident, rebuilds the timeline and names the culprit:

> **Process backup-agent (pid 4242) caused 95% of disk I/O (463 MB) in the 10 seconds before the I/O stall.**

Linux is implemented (procfs + PSI always, eBPF optionally). Windows/ETW is specified, not built
(`collectors/etw_stub.py` documents the exact contract). Everything above the collectors is OS-independent.

## Quick start (no root needed)

```bash
make test           # 17 tests
make bench          # accuracy (300 seeded trials) - see docs/BENCHMARK.md
make simulate       # synthetic incidents (io, mem, cpu, hang, victim, shared) -> ./sample-reports/*.html|txt|json
make serve          # browse reports at http://127.0.0.1:8470
```

Live demo with *real* bounded load (recorder + fault injector + report):

```bash
make demo           # I/O hog      (also: make demo-cpu, make demo-mem)
sudo -E make demo   # same, with eBPF if python3-bpfcc is installed (make deps)
```

Install as a boot-time service (systemd, auto-restart, RAM/CPU capped):

```bash
sudo scripts/install.sh              # copies to /opt/blackbox, enables + starts blackbox.service
sudo blackbox snapshot               # capture an incident right now (manual)
sudo blackbox list                   # saved incidents
sudo blackbox report latest          # plain-text report  (--format html|json, --out FILE)
sudo blackbox prune                  # apply retention (also runs hourly; default 7 days)
blackbox validate FILE               # check a recording (*.jsonl) or report (*.json) against the schema
sudo scripts/uninstall.sh [--purge]
```

Real use without installing:

```bash
sudo -E PYTHONPATH=src python3 -m blackbox doctor      # what does this machine support?
sudo -E PYTHONPATH=src python3 -m blackbox record -v   # run the recorder
sudo -E PYTHONPATH=src python3 -m blackbox analyze     # post-mortem after a hang/reboot
```

## How it works

```
 collectors (OS specific)        common Event format        OS-independent core
 ┌─────────────────────┐        ┌────────────────┐   ┌───────────────────────────────┐
 │ procfs + PSI        │──────▶ │ sys.sample     │──▶│ MemRing (180 s, RAM)          │
 │ eBPF (opt.)         │        │ proc.sample    │   │ DiskLog (rolling JSONL, fsync)│
 │ ETW (planned)       │        │ sched.delay    │   │ Detector  (thresholds+PSI)    │
 └─────────────────────┘        │ disk.io        │   │ Analyzer  (timeline + blame)  │
                                │ mem.oom_kill   │   │ Report    (txt/json/html)     │
                                └────────────────┘   └───────────────────────────────┘
```

* **Black-box property:** the log is on disk. After a hang + power cycle, the next start (or `blackbox analyze`)
  finds the log ended without a clean `stop` and builds a post-mortem from the last seconds recorded.
* **Triggers:** low `MemAvailable`, PSI memory/IO/CPU stalls, scheduler latency, recorder-tick jitter
  (the machine froze), OOM kill, abrupt end of log. `sustain` consecutive bad samples avoid flapping; OOM kills
  always get their own report.
* **Attribution** (explainable on purpose): share = process's consumption ÷ machine-wide total in the `pre_s` window.
  Workers with the same name (chrome, a forking backup job) are merged into one culprit.
  Memory blame = RSS growth; the OOM *victim* is reported separately because it is often not the *cause*.
* **eBPF adds:** true run-queue latency per task, block-layer bytes per issuing task, OOM victim events
  (`src/blackbox/bpf/blackbox.c`, ~70 lines, only counters in-kernel). Without it BlackBox still works from procfs/PSI.

## Layout

```
src/blackbox/  cli.py recorder.py detector.py analyzer.py report.py ring.py schema.py config.py
               simulate.py stress.py doctor.py serve.py util.py
               collectors/{procfs,ebpf,etw_stub}.py   bpf/blackbox.c
               validate.py  schemas/{event,incident}.schema.json
packaging/blackbox.service   scripts/{demo,install,uninstall}.sh
docs/REQUIREMENTS_TRACE.md   <- every requirement of the URD -> status + how to verify
tests/ (33)  sample-reports/  blackbox.toml.example
```

## Security posture (it is a root daemon that parses attacker-influenced data)

* Process names are attacker-controlled: HTML output escapes everything + a no-script CSP; text output strips control chars.
* Log/data dirs are `0700`, files `0600`; reports and the raw events saved with them are `0640` (admin only).
* Report server: loopback by default, GET/HEAD only, strict filename allow-list (no traversal), security headers.
* Recorder never trusts a collector: exceptions are contained; disk-full never blocks sampling (writer thread).
* Pure standard library at runtime; `bcc` is optional.

## Known limitations (say these before a mentor asks)

* eBPF path is written against BCC tracepoints but **not exercised in the build sandbox** — run `make doctor`, then `sudo make demo`.
* Block I/O seen by eBPF is attributed to the *issuing* task: buffered writes may show up as `kworker` (procfs `write_bytes` is used as the cross-check).
* A process that exits within one tick is invisible to procfs deltas (eBPF catches it).
* If the kernel is so wedged that userspace cannot run, nothing can sample; BlackBox reports the *last good seconds* (post-mortem).
* Sampling is 1 Hz by default (`interval`), so sub-second spikes are averaged.
* Windows: not implemented.
* Not yet measured: 2,000-process / 10,000-events-per-second scale (NFR-13) and a real power-cut freeze test (a `kill -9` test is done: last event was 0.4 s before the kill).
