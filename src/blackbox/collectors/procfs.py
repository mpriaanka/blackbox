"""Linux collector built on /proc and PSI. Needs no root for system metrics
(per-process I/O of *other* users' processes needs root) and no kernel
extras, so BlackBox always has a working baseline even where eBPF is not
available. eBPF only *adds* precision (see ebpf.py)."""
from __future__ import annotations

import os
import re
import time

from ..schema import ALL_PROCS, Event, Kind

_PAGE_MB = os.sysconf("SC_PAGE_SIZE") / 1048576.0
_HZ = os.sysconf("SC_CLK_TCK")
_DISK_RE = re.compile(r"^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme\d+n\d+|mmcblk\d+|hd[a-z]+)$")
_KILLED_RE = re.compile(r"[Kk]illed process (\d+) \((.+?)\)(?:.*?anon-rss:(\d+)kB)?")


def _read(path: str) -> str | None:
    """Raw os-level read: ~2x cheaper than open()/TextIOWrapper, which matters at 2000+ processes."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return None
    try:
        return os.read(fd, 65536).decode("utf-8", "replace")
    except OSError:
        return None
    finally:
        os.close(fd)


class ProcfsCollector:
    name = "procfs"

    def __init__(self, cfg, emit_sched: bool = True):
        self.cfg = cfg
        self.emit_sched = emit_sched
        self.ncpu = os.cpu_count() or 1
        self._t_prev: float | None = None
        self._cpu_prev: list[int] | None = None
        self._psi_prev: dict[str, int] = {}
        self._vm_prev: dict[str, int] = {}
        self._disk_prev: tuple[int, int, int, int, int] | None = None
        self._proc_prev: dict[int, dict] = {}
        self._kmsg_fd: int | None = None
        self._oom_counter_prev: int | None = None

    # ------------------------------------------------------------------
    def start(self) -> None:
        try:
            self._kmsg_fd = os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK)
            os.lseek(self._kmsg_fd, 0, os.SEEK_END)      # only new messages
        except OSError:
            self._kmsg_fd = None

    def close(self) -> None:
        if self._kmsg_fd is not None:
            os.close(self._kmsg_fd)
            self._kmsg_fd = None

    # ------------------------------------------------------------------
    def poll(self, now: float) -> list[Event]:
        if self._kmsg_fd is None and self._t_prev is None:
            self.start()
        dt = (now - self._t_prev) if self._t_prev else self.cfg.interval
        dt = max(dt, 1e-3)
        out: list[Event] = []

        cpu_pct, iowait_pct = self._cpu(dt)
        mem = self._meminfo()
        psi = self._psi(dt)
        vm = self._vmstat(dt)
        procs, ptot, sched_evs = self._processes(now, dt)
        out.extend(sched_evs)
        disk = self._disk(now, dt)
        if disk:
            out.append(disk)
        out.extend(self._oom(now))

        load1 = 0.0
        la = _read("/proc/loadavg")
        if la:
            load1 = float(la.split()[0])

        sample = dict(
            dt=round(dt, 3), cpu_pct=cpu_pct, iowait_pct=iowait_pct,
            mem_total_mb=mem["total"], mem_avail_mb=mem["avail"],
            mem_avail_pct=round(100.0 * mem["avail"] / mem["total"], 2) if mem["total"] else 100.0,
            swap_used_mb=mem["swap_used"], load1=load1, ncpu=self.ncpu,
            psi_cpu_some=psi.get("cpu_some"), psi_mem_some=psi.get("mem_some"),
            psi_mem_full=psi.get("mem_full"), psi_io_some=psi.get("io_some"),
            psi_io_full=psi.get("io_full"),
            majflt_ps=vm["majflt_ps"], swap_io_ps=vm["swap_io_ps"],
            proc_rd_b=ptot["rd"], proc_wr_b=ptot["wr"], proc_cpu_ms=round(ptot["cpu_ms"], 1),
        )
        out.insert(0, Event(now, Kind.SYS_SAMPLE, data=sample, src=self.name))
        out.extend(procs)
        self._t_prev = now
        return out

    # -- system pieces -------------------------------------------------
    def _cpu(self, dt: float) -> tuple[float, float]:
        txt = _read("/proc/stat")
        if not txt:
            return 0.0, 0.0
        vals = [int(x) for x in txt.splitlines()[0].split()[1:9]]
        prev, self._cpu_prev = self._cpu_prev, vals
        if prev is None:
            return 0.0, 0.0
        d = [a - b for a, b in zip(vals, prev)]
        total = sum(d) or 1
        idle, iow = d[3], d[4]
        return round(100.0 * (total - idle - iow) / total, 2), round(100.0 * iow / total, 2)

    @staticmethod
    def _meminfo() -> dict:
        info: dict[str, int] = {}
        for line in (_read("/proc/meminfo") or "").splitlines():
            k, _, v = line.partition(":")
            try:
                info[k] = int(v.split()[0])
            except (ValueError, IndexError):
                pass
        total = info.get("MemTotal", 0) / 1024.0
        avail = info.get("MemAvailable", info.get("MemFree", 0)) / 1024.0
        swap = (info.get("SwapTotal", 0) - info.get("SwapFree", 0)) / 1024.0
        return {"total": round(total, 1), "avail": round(avail, 1), "swap_used": round(swap, 1)}

    def _psi(self, dt: float) -> dict:
        """PSI 'total=' counters are cumulative microseconds stalled."""
        res: dict[str, float | None] = {}
        for res_name, short in (("cpu", "cpu"), ("memory", "mem"), ("io", "io")):
            txt = _read(f"/proc/pressure/{res_name}")
            if not txt:
                continue
            for line in txt.splitlines():
                parts = line.split()
                kind = parts[0]                      # some | full
                total = int(dict(p.split("=") for p in parts[1:])["total"])
                key = f"{short}_{kind}"
                prev = self._psi_prev.get(key)
                self._psi_prev[key] = total
                if prev is not None:
                    res[key] = round(min(100.0, (total - prev) / (dt * 1e6) * 100.0), 2)
        return res

    def _vmstat(self, dt: float) -> dict:
        cur: dict[str, int] = {}
        for line in (_read("/proc/vmstat") or "").splitlines():
            k, _, v = line.partition(" ")
            if k in ("pgmajfault", "pswpin", "pswpout", "oom_kill"):
                cur[k] = int(v)
        prev, self._vm_prev = self._vm_prev, cur
        if not prev:
            return {"majflt_ps": 0.0, "swap_io_ps": 0.0}
        d = lambda k: cur.get(k, 0) - prev.get(k, 0)  # noqa: E731
        self._oom_delta = d("oom_kill")
        return {"majflt_ps": round(d("pgmajfault") / dt, 1),
                "swap_io_ps": round((d("pswpin") + d("pswpout")) / dt, 1)}

    # -- per process -----------------------------------------------------
    def _processes(self, now: float, dt: float):
        cur: dict[int, dict] = {}
        rows: list[dict] = []
        tot = {"rd": 0, "wr": 0, "cpu_ms": 0.0}
        sched_total = 0.0
        sched_max = 0.0
        sched_n = 0
        have_prev = bool(self._proc_prev)
        up = _read("/proc/uptime")
        try:
            uptime = float(up.split()[0]) if up else None
        except (ValueError, IndexError):
            uptime = None
        me = os.getpid()
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            pid = int(name)
            if pid == me:
                continue                   # never blame the recorder for the load it observes
            base = f"/proc/{pid}"
            stat = _read(f"{base}/stat")
            if not stat:
                continue
            try:
                head, _, rest = stat.rpartition(")")
                comm = head.split("(", 1)[1]
                f = rest.split()
                state = f[0]
                cpu_ticks = int(f[11]) + int(f[12])
                majflt = int(f[9])
                rss_mb = int(f[21]) * _PAGE_MB
            except (IndexError, ValueError):
                continue
            p = self._proc_prev.get(pid)
            if p is None and have_prev and uptime is not None:
                # Born since the previous tick (e.g. during a stall, when ticks are far apart): its
                # whole lifetime so far happened inside this interval, so use a zero baseline
                # instead of dropping the first sample - otherwise the process that caused a
                # stall is invisible exactly when it matters most.
                try:
                    age = uptime - int(f[19]) / _HZ
                except (IndexError, ValueError):
                    age = None
                if age is not None and age <= dt + 1.0:
                    p = dict(comm=comm, cpu=0, rd=0, wr=0, maj=0, dly=0)
            # Cost control (NFR-01): only read /proc/<pid>/io and /schedstat for processes that
            # can have done I/O or waited for a CPU this tick - they used CPU time, or are
            # running (R) / blocked on I/O (D). Idle sleepers cost ONE read instead of three;
            # their counters are carried over and any change is picked up when they next wake.
            if p is not None and p["comm"] == comm and cpu_ticks == p["cpu"] and state not in "RD":
                rd, wr, delay_ns = p["rd"], p["wr"], p["dly"]
            else:
                rd = wr = 0
                io = _read(f"{base}/io")
                if io:
                    for line in io.splitlines():
                        if line.startswith("read_bytes:"):
                            rd = int(line.split()[1])
                        elif line.startswith("write_bytes:"):
                            wr = int(line.split()[1])
                delay_ns = 0
                ss = _read(f"{base}/schedstat")
                if ss:
                    try:
                        delay_ns = int(ss.split()[1])
                    except (IndexError, ValueError):
                        pass
            cur[pid] = dict(comm=comm, cpu=cpu_ticks, rd=rd, wr=wr, maj=majflt, dly=delay_ns)
            if p is None or p["comm"] != comm:
                continue                   # first sighting: no delta yet
            row = dict(pid=pid, comm=comm, rss_mb=round(rss_mb, 1),
                       cpu_ms=max(0.0, (cpu_ticks - p["cpu"]) * 1000.0 / _HZ),
                       rd_b=max(0, rd - p["rd"]), wr_b=max(0, wr - p["wr"]),
                       majflt=max(0, majflt - p["maj"]),
                       sched_ms=max(0.0, (delay_ns - p["dly"]) / 1e6))
            rows.append(row)
            tot["rd"] += row["rd_b"]
            tot["wr"] += row["wr_b"]
            tot["cpu_ms"] += row["cpu_ms"]
            if row["sched_ms"] > 0:
                sched_total += row["sched_ms"]
                sched_n += 1
                sched_max = max(sched_max, row["sched_ms"])
        self._proc_prev = cur
        self._rss_all = {r["pid"]: r["rss_mb"] for r in rows}

        n = self.cfg.top_n
        picked: dict[int, dict] = {}
        for key in ("rss_mb", "_io", "cpu_ms", "majflt", "sched_ms"):
            def score(r, key=key):
                return r["rd_b"] + r["wr_b"] if key == "_io" else r[key]
            for r in sorted(rows, key=score, reverse=True)[:n]:
                if score(r) > 0:
                    picked[r["pid"]] = r
        events = [Event(now, Kind.PROC_SAMPLE, pid=r["pid"], comm=r["comm"], src=self.name,
                        data={k: r[k] for k in ("rss_mb", "cpu_ms", "rd_b", "wr_b", "majflt", "sched_ms")})
                  for r in picked.values()]
        sched_evs: list[Event] = []
        if self.emit_sched:
            sched_evs.append(Event(now, Kind.SCHED_DELAY, 0, ALL_PROCS, src=self.name,
                                   data=dict(total_ms=round(sched_total, 2),
                                             max_ms=round(sched_max, 2), count=sched_n)))
        return events, tot, sched_evs

    # -- disk ------------------------------------------------------------
    def _disk(self, now: float, dt: float) -> Event | None:
        txt = _read("/proc/diskstats")
        if not txt:
            return None
        ops_r = sec_r = ms_r = ops_w = sec_w = ms_w = 0
        for line in txt.splitlines():
            f = line.split()
            if len(f) < 14 or not _DISK_RE.match(f[2]):
                continue
            ops_r += int(f[3]); sec_r += int(f[5]); ms_r += int(f[6])
            ops_w += int(f[7]); sec_w += int(f[9]); ms_w += int(f[10])
        cur = (ops_r + ops_w, sec_r, sec_w, ms_r + ms_w, 0)
        prev, self._disk_prev = self._disk_prev, cur
        if prev is None:
            return None
        ops = cur[0] - prev[0]
        lat = (cur[3] - prev[3]) / ops if ops > 0 else 0.0
        return Event(now, Kind.DISK_IO, 0, ALL_PROCS, src=self.name,
                     data=dict(rd_bytes=(cur[1] - prev[1]) * 512, wr_bytes=(cur[2] - prev[2]) * 512,
                               ops=ops, avg_lat_ms=round(lat, 2), max_lat_ms=None))

    # -- OOM kills -------------------------------------------------------
    def _oom(self, now: float) -> list[Event]:
        out: list[Event] = []
        if self._kmsg_fd is not None:
            while True:
                try:
                    rec = os.read(self._kmsg_fd, 8192).decode("utf-8", "replace")
                except BlockingIOError:
                    break
                except OSError:
                    break
                msg = rec.partition(";")[2]
                m = _KILLED_RE.search(msg)
                if m and ("Out of memory" in msg or "oom" in msg.lower()):
                    d = {"rss_mb": round(int(m.group(3)) / 1024, 1)} if m.group(3) else {}
                    out.append(Event(now, Kind.OOM_KILL, int(m.group(1)), m.group(2),
                                     data=dict(src="kmsg", **d), src=self.name))
        elif getattr(self, "_oom_delta", 0) > 0:
            out.append(Event(now, Kind.OOM_KILL, 0, "?", data={"src": "inferred"}, src=self.name))
        self._oom_delta = 0
        return out
