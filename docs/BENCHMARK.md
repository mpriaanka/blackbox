# BlackBox benchmark results

Reproduce: `make bench` (all three) or `blackbox bench sim|live|overhead`.
Machine: 2-core, 8 GB Linux VM (kernel 6.18), procfs/PSI mode (eBPF not available there). Date: 2026-11-08.

## 1. Culprit accuracy (URD target: >= 90 % of seeded incidents)

**Live fault injection** - real stress processes, real recorder, real kernel counters (`bench live --n 3`):

| fault | trials | detected | culprit correct | share assigned to culprit |
|-------|-------:|---------:|----------------:|---------------------------|
| disk I/O hog | 3 | 100 % | 100 % | 100 % |
| CPU hog | 3 | 100 % | 100 % | 95-97 % |
| memory hog | 3 | 100 % | 100 % | 80-90 % |
| **all** | **9** | **100 %** | **100 %** | |

Run twice (before and after the collector optimisation in section 2): 9/9 both times.

**Synthetic seeded trials** (`bench sim --n 50`, 300 trials): random culprit name, magnitude (0.6x-1.5x),
fault time, and a 50 % chance of a steady heavy "decoy" neighbour that must not be blamed.

| scenario | trials | culprit correct |
|----------|-------:|----------------:|
| io / mem / cpu / hang | 50 each | 100 % |
| victim (small process OOM-killed, big one is the cause) | 50 | 100 % - cause named, victim reported separately |
| shared (two processes split the blame) | 50 | 100 % - both named and the report says the cause is shared |

**Read this honestly:** the synthetic trials are produced by my own generator, so 100 % there shows the analysis
is internally consistent, not that it is right on all real workloads. The live run is real but small (n = 9) and
uses clean single-culprit faults. A fair next step is more live trials with mixed workloads running at the same time.

## 2. Overhead (URD NFR-01: < 2 % of total CPU, < 150 MB RAM) - `bench overhead`

| case | processes | recorder CPU (of one core) | of this 2-core machine | RSS | poll time avg / max |
|------|----------:|---------------------------:|-----------------------:|----:|--------------------:|
| idle | 67 | 0.5 % | 0.25 % | 16 MB | 2 / 3 ms |
| busy server | 2,066 | 2.9 % | 1.5 % | 19 MB | 26 / 40 ms |
| busy server + CPU stress on both cores | 2,071 | 2.9 % | 1.5 % | 19 MB | 74 / 100 ms |

NFR-01 passes. The first measurement at 2,000 processes was **8.1 % of one core (4 % of the machine) - a fail**.
The fix: `/proc/<pid>/io` and `/schedstat` are now read only for processes that used CPU, are running, or are
blocked on I/O; idle processes cost one read instead of three. Trade-off: a process that is idle for a tick has
its counters carried over, so I/O it did while asleep without using CPU would be attributed to its next active tick.
Live accuracy was re-measured after the change (9/9).

Not measured: 10,000 events/s (NFR-13). The procfs collector emits ~15 events/s; that rate is only reachable with
the eBPF collector, which has not been run yet.

## 3. Not yet covered
- eBPF collector on real hardware.
- Real power-cut / VM-freeze test (a `kill -9` test is done: last event 0.36 s before the kill).
- Accuracy with several unrelated heavy processes at once on a real machine.
- Reader test for report wording (NFR-11).
