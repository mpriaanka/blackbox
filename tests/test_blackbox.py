import json, os, tempfile, time, unittest, urllib.request, threading
from pathlib import Path

from blackbox.analyzer import analyze
from blackbox.config import Config
from blackbox.detector import Detector, Trigger
from blackbox.report import to_html, to_text, write_all
from blackbox.ring import DiskLog, MemRing
from blackbox.schema import Event, Kind
from blackbox import simulate


def first_trigger(events, cfg=None):
    det = Detector(cfg or Config())
    for e in events:
        t = det.feed(e)
        if t:
            return t


class SchemaRing(unittest.TestCase):
    def test_roundtrip(self):
        e = Event(1.5, Kind.PROC_SAMPLE, 7, "x", {"a": 1})
        self.assertEqual(Event.from_json(e.to_json()).data, {"a": 1})

    def test_memring_expires(self):
        r = MemRing(5); r.extend([Event(float(i), "k") for i in range(20)])
        self.assertEqual(r.window(0, 100)[0].ts, 14.0)

    def test_disklog_survives_torn_line_and_rotates(self):
        with tempfile.TemporaryDirectory() as d:
            log = DiskLog(d, 500, 3); log.start()
            for i in range(50):
                log.write([Event(float(i), "k", data={"i": i})])
            time.sleep(0.4); log.close()
            self.assertLessEqual(len(DiskLog.segments(d)), 3)
            with open(DiskLog.segments(d)[-1], "a") as f:
                f.write('{"v":1,"ts":9')                       # torn write
            self.assertTrue(list(DiskLog.read_events(d)))


class Scenarios(unittest.TestCase):
    cfg = Config()

    def run_s(self, name):
        ev = simulate.generate(name)
        det = Detector(self.cfg)
        trigs = [x for x in (det.feed(e) for e in ev) if x]
        t = next((x for x in trigs if x.rule == "oom_kill"), trigs[0] if trigs else
                 Trigger(max(e.ts for e in ev), "abrupt_end", "stall", "x"))
        return t, analyze(ev, t, self.cfg)

    def test_io(self):
        t, inc = self.run_s("io")
        self.assertEqual(t.category, "io")
        self.assertEqual(inc["culprit"]["comm"], "backup-agent")
        self.assertGreater(inc["culprit"]["share"], 60)
        self.assertIn("disk I/O", inc["headline"])

    def test_mem_and_oom(self):
        t, inc = self.run_s("mem")
        self.assertEqual(inc["culprit"]["comm"], "leaky-java")
        self.assertEqual(inc["primary_dimension"], "mem")
        self.assertEqual(t.rule, "oom_kill")
        self.assertIn("OOM-killed", inc["headline"])
        self.assertLessEqual(sum(r["share"] for r in inc["dimensions"]["io"]), 100.1)

    def test_cpu(self):
        t, inc = self.run_s("cpu")
        self.assertEqual(inc["culprit"]["comm"], "ffmpeg")
        self.assertEqual(inc["primary_dimension"], "cpu")

    def test_hang_blames_last_heavy_writer(self):
        t, inc = self.run_s("hang")
        self.assertEqual(inc["culprit"]["comm"], "backup-agent")
        self.assertGreater(inc["culprit"]["share"], 70)

    def test_quiet_system_never_triggers(self):
        ev = simulate.generate("io", fault_at=10_000)
        self.assertIsNone(first_trigger(ev))


class Detection(unittest.TestCase):
    def test_sustain_and_cooldown(self):
        cfg = Config(); det = Detector(cfg)
        bad = lambda ts: Event(ts, Kind.SYS_SAMPLE, data={"mem_avail_pct": 1.0})
        self.assertIsNone(det.feed(bad(0)))            # 1st bad sample: not yet
        self.assertIsNotNone(det.feed(bad(1)))         # 2nd: fires
        self.assertIsNone(det.feed(bad(2))); self.assertIsNone(det.feed(bad(3)))  # cooldown

    def test_stall_and_oom_fire_immediately(self):
        self.assertEqual(Detector(Config()).feed(Event(1, Kind.HEARTBEAT, data={"jitter_s": 9})).rule, "stall")
        self.assertEqual(Detector(Config()).feed(Event(1, Kind.OOM_KILL, 5, "x")).rule, "oom_kill")


class Security(unittest.TestCase):
    EVIL = '<script>alert(1)</script>"><img src=x onerror=alert(2)>'

    def _inc(self):
        ev = simulate.generate("io")
        for e in ev:
            if e.comm == "backup-agent":
                e.comm = self.EVIL + "\x1b[31m"
        t = first_trigger(ev)
        return analyze(ev, t, Config())

    def test_html_escapes_process_names(self):
        h = to_html(self._inc())
        self.assertNotIn("<script>alert(1)", h)
        self.assertNotIn("<img src=x", h)
        self.assertIn("Content-Security-Policy", h)

    def test_text_strips_control_chars(self):
        self.assertNotIn("\x1b", to_text(self._inc()))

    def test_server_blocks_traversal_and_writes(self):
        from http.server import ThreadingHTTPServer
        from blackbox.serve import make_handler
        with tempfile.TemporaryDirectory() as d:
            write_all(simulate.run("io", d), d)
            (Path(d).parent / "secret.txt").write_text("s3cret")
            srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(Path(d)))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{srv.server_port}"
            def code(path, method="GET"):
                try:
                    return urllib.request.urlopen(urllib.request.Request(base + path, method=method)).status
                except urllib.error.HTTPError as e:
                    return e.code
            self.assertEqual(code("/"), 200)
            self.assertEqual(code("/../secret.txt"), 404)
            self.assertEqual(code("/%2e%2e/secret.txt"), 404)
            self.assertEqual(code("/etc/passwd"), 404)
            self.assertEqual(code("/", "POST"), 405)
            srv.shutdown()

    def test_log_files_are_private(self):
        with tempfile.TemporaryDirectory() as d:
            log = DiskLog(d, 10_000, 2); log.start(); log.write([Event(1.0, "k")]); time.sleep(0.2); log.close()
            self.assertEqual(os.stat(Path(d) / "log").st_mode & 0o077, 0)
            self.assertEqual(os.stat(DiskLog.segments(d)[0]).st_mode & 0o077, 0)


class Config_(unittest.TestCase):
    def test_override_and_unknown_key(self):
        c = Config.load(None, interval=0.5, bogus=1)
        self.assertEqual(c.interval, 0.5)


@unittest.skipUnless(os.path.exists("/proc/stat"), "needs Linux")
class LiveProcfs(unittest.TestCase):
    def test_collector_produces_valid_sample(self):
        from blackbox.collectors.procfs import ProcfsCollector
        c = ProcfsCollector(Config()); c.poll(time.time()); time.sleep(0.3)
        evs = c.poll(time.time())
        s = [e for e in evs if e.kind == Kind.SYS_SAMPLE][0].data
        self.assertGreater(s["mem_total_mb"], 0)
        self.assertTrue(0 <= s["mem_avail_pct"] <= 100)
        for e in evs:
            json.loads(e.to_json())
        c.close()

    def test_end_to_end_recorder_and_postmortem(self):
        from blackbox.recorder import Recorder, analyze_log
        with tempfile.TemporaryDirectory() as d:
            cfg = Config(data_dir=d, interval=0.2, use_ebpf=False)
            Recorder(cfg).run(duration=1.5)
            self.assertTrue(list(DiskLog.read_events(d)))
            self.assertEqual(analyze_log(cfg), [])     # healthy box: nothing to report


class QuickWins(unittest.TestCase):
    """FR-10 snapshot, FR-15/NFR-03 limitations+drops, FR-16/20 schema, FR-19 preflight,
    FR-21 copied recordings, FR-23 list/report, FR-24 retention, NFR-06 permissions."""

    def _cfg(self, d):
        return Config(data_dir=d, interval=0.2, use_ebpf=False)

    def _record(self, d, secs=1.5):
        from blackbox.recorder import Recorder
        Recorder(self._cfg(d)).run(duration=secs)

    def test_disklog_counts_dropped_instead_of_blocking(self):
        with tempfile.TemporaryDirectory() as d:
            log = DiskLog(d, 10_000, 2, max_queue=1)       # writer thread NOT started: queue fills
            t = time.monotonic()
            for i in range(5):
                log.write([Event(float(i), "k")] * 3)
            self.assertLess(time.monotonic() - t, 0.5)     # never blocked
            self.assertEqual(log.dropped, 12)

    def test_limitations_flag_gap_and_drops_and_last_event(self):
        ev = simulate.generate("io")
        ev = [e for e in ev if not (T_GAP[0] <= e.ts <= T_GAP[1])]
        for e in ev:
            if e.kind == Kind.HEARTBEAT:
                e.data["dropped"] = 0 if e.ts < simulate.T0 + 30 else 17
        t = Trigger(simulate.T0 + 35, "psi_io", "io", "x")
        lim = analyze(ev, t, Config())["limitations"]
        self.assertTrue(lim["gaps"])
        self.assertEqual(lim["dropped_events"], 17)
        self.assertIsNotNone(lim["last_event_time"])
        self.assertTrue(any("gap" in n for n in lim["notes"]))

    def test_manual_snapshot(self):
        from blackbox.recorder import snapshot
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(snapshot(self._cfg(d)))
            self._record(d)
            inc, evs = snapshot(self._cfg(d))
            self.assertEqual(inc["trigger"]["rule"], "manual")
            self.assertTrue(evs)

    def test_incident_files_private_and_raw_events_saved(self):
        with tempfile.TemporaryDirectory() as d:
            ev = simulate.generate("io"); t = first_trigger(ev)
            inc = analyze(ev, t, Config())
            paths = write_all(inc, d + "/r", ev[:50])
            for p in paths.values():
                self.assertEqual(os.stat(p).st_mode & 0o007, 0, p)      # nothing world-readable
            self.assertEqual(os.stat(d + "/r").st_mode & 0o007, 0)
            self.assertTrue(paths["events"].endswith(".events.jsonl"))

    def test_schema_validation_accepts_real_output_rejects_broken(self):
        from blackbox.validate import validate_file
        with tempfile.TemporaryDirectory() as d:
            for sc in simulate.SCENARIOS:
                inc = simulate.run(sc, d)
                n, errs = validate_file(inc["_paths"]["json"])
                self.assertEqual(errs, [], (sc, errs))
            ev = simulate.generate("io")
            p = Path(d) / "x.jsonl"
            p.write_text("".join(e.to_json() + "\n" for e in ev))
            self.assertEqual(validate_file(str(p))[1], [])
            bad = Path(d) / "bad.json"
            j = json.loads(Path(inc["_paths"]["json"]).read_text()); del j["headline"]; j["confidence"] = "sure"
            bad.write_text(json.dumps(j))
            errs = validate_file(str(bad))[1]
            self.assertTrue(any("headline" in e for e in errs) and any("confidence" in e for e in errs))
            torn = Path(d) / "torn.jsonl"; torn.write_text(p.read_text() + '{"v":1,"ts":')
            self.assertTrue(any("truncated" in e for e in validate_file(str(torn))[1]))

    def test_recording_copied_to_another_machine_gives_same_verdict(self):
        from blackbox.recorder import analyze_events
        with tempfile.TemporaryDirectory() as d:
            inc = simulate.run("io", d)
            self.assertIn("events", inc["_paths"])
            evs = [Event.from_json(l) for l in Path(inc["_paths"]["events"]).read_text().splitlines()]
            res = analyze_events(Config(), evs, detect_abrupt=False)
            self.assertEqual(res[0]["culprit"]["comm"], "backup-agent")

    def test_retention_prunes_only_old_incident_files(self):
        from blackbox.recorder import prune_reports, reports_dir
        with tempfile.TemporaryDirectory() as d:
            cfg = Config(data_dir=d, retention_days=7)
            rd = Path(reports_dir(cfg)); rd.mkdir(parents=True)
            old, new, other = rd / "incident-old.json", rd / "incident-new.json", rd / "keep.txt"
            for f in (old, new, other):
                f.write_text("x")
            past = time.time() - 8 * 86400
            os.utime(old, (past, past)); os.utime(other, (past, past))
            self.assertEqual(prune_reports(cfg), 1)
            self.assertFalse(old.exists()); self.assertTrue(new.exists()); self.assertTrue(other.exists())
            cfg.retention_days = 0
            os.utime(new, (past, past)); self.assertEqual(prune_reports(cfg), 0)

    def test_preflight_rejects_old_kernel_and_foreign_os(self):
        from unittest import mock
        from blackbox import doctor
        with mock.patch("platform.release", return_value="3.10.0-1160.el7"):
            fatal, _ = doctor.preflight(Config())
        self.assertTrue(any("older than" in f for f in fatal))
        with mock.patch("sys.platform", "win32"):
            fatal, _ = doctor.preflight(Config())
        self.assertTrue(any("unsupported platform" in f for f in fatal))
        fatal, _ = doctor.preflight(Config())
        self.assertEqual(fatal, [])                       # this machine is fine

    def test_cli_list_report_snapshot_prune_validate(self):
        import io, contextlib
        from blackbox.cli import main
        with tempfile.TemporaryDirectory() as d:
            self._record(d)
            def run(*a):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = main(list(a) + ["--data-dir", d] if a[0] not in ("validate",) else list(a))
                return rc, buf.getvalue()
            self.assertEqual(run("list")[0], 0)
            self.assertIn("no saved incidents", run("list")[1])
            rc, out = run("snapshot"); self.assertEqual(rc, 0); self.assertIn("manual snapshot", out)
            rc, out = run("list"); self.assertIn("manual", out)
            rc, out = run("report", "latest"); self.assertEqual(rc, 0); self.assertIn("BLACKBOX INCIDENT REPORT", out)
            rc, out = run("report", "latest", "--format", "json"); self.assertEqual(json.loads(out)["trigger"]["rule"], "manual")
            rc, out = run("prune"); self.assertIn("removed 0", out)
            jf = next(Path(d, "reports").glob("*.json"))
            self.assertEqual(run("validate", str(jf))[0], 0)
            self.assertEqual(run("validate", str(next(Path(d, "reports").glob("*.events.jsonl"))))[0], 0)

    def test_postmortem_after_crash_even_on_instant_restart(self):
        from blackbox.recorder import analyze_log
        with tempfile.TemporaryDirectory() as d:
            cfg = Config(data_dir=d)
            log = DiskLog(d, 1_000_000, 4); log.start()
            now = time.time()
            log.write([Event(now - 3, Kind.LIFECYCLE, data={"state": "start"})]
                      + [e for e in _shift(simulate.generate("io", fault_at=10_000, length=12), now - 12)])
            time.sleep(0.4); log.close()                  # no 'stop' marker = killed
            self.assertEqual(analyze_log(cfg), [])        # live `analyze` right after: still looks healthy
            inc = analyze_log(cfg, min_silence=0)         # start-up post-mortem: knows it crashed
            self.assertEqual(len(inc), 1)
            self.assertEqual(inc[0]["trigger"]["rule"], "abrupt_end")
            self.assertIn("nothing is known", " ".join(inc[0]["limitations"]["notes"]))

    def test_victim_is_not_blamed_for_the_pressure(self):
        """URD FR-17: a small process killed because a big one ate the memory."""
        ev = simulate.generate("victim")
        det = Detector(Config()); trigs = [t for t in (det.feed(e) for e in ev) if t]
        t = next(x for x in trigs if x.rule == "oom_kill")
        inc = analyze(ev, t, Config())
        self.assertEqual(t.detail.split()[2], "cron")                     # the victim
        self.assertEqual(inc["culprit"]["comm"], "leaky-java")            # the cause
        self.assertIn("OOM-killed cron", inc["headline"])
        self.assertEqual([o["comm"] for o in inc["oom_kills"]], ["cron"])

    def test_shared_cause_is_reported_as_shared(self):
        """URD 4.2 alternate path: no single process dominates."""
        ev = simulate.generate("shared"); t = first_trigger(ev)
        inc = analyze(ev, t, Config())
        self.assertTrue(inc["culprit"]["shared"])
        self.assertIn("No single process dominates", inc["headline"])
        self.assertIn("backup-agent", inc["headline"]); self.assertIn("rsync", inc["headline"])

    def test_clear_culprit_is_not_called_shared(self):
        ev = simulate.generate("io"); inc = analyze(ev, first_trigger(ev), Config())
        self.assertFalse(inc["culprit"].get("shared", False))
        self.assertNotIn("No single process", inc["headline"])

    def test_decoy_neighbour_is_not_blamed(self):
        for sc, want in (("io", "backup-agent"), ("cpu", "ffmpeg"), ("mem", "leaky-java")):
            ev = simulate.generate(sc, decoy=True)
            det = Detector(Config()); trigs = [x for x in (det.feed(e) for e in ev) if x]
            t = next((x for x in trigs if x.rule == "oom_kill"), trigs[0])
            self.assertEqual(analyze(ev, t, Config())["culprit"]["comm"], want, sc)

    def test_bench_sim_meets_target(self):
        from blackbox import bench
        rows = [bench.sim_trial(sc, 5000 + i) for sc in simulate.SCENARIOS for i in range(8)]
        self.assertGreaterEqual(sum(r["correct"] for r in rows) / len(rows), 0.9)

    def test_systemd_unit_has_restart_and_limits(self):
        txt = (Path(__file__).parent.parent / "packaging" / "blackbox.service").read_text()
        for needle in ("Restart=always", "RestartSec=5", "MemoryMax=150M", "WantedBy=multi-user.target",
                       "StartLimitIntervalSec=0"):
            self.assertIn(needle, txt)


class StallAttribution(unittest.TestCase):
    """Found on a real VM: a CPU hog starved the recorder for 14 s, the hog was first seen only
    after the gap (no baseline), and the report blamed a process that wrote 8 KB."""

    @staticmethod
    def _gap_events(hog_cpu_ms=28000.0):
        t0 = simulate.T0
        ev = []
        sysd = dict(dt=1.0, cpu_pct=5.0, iowait_pct=0.0, mem_total_mb=4000.0, mem_avail_mb=3000.0,
                    mem_avail_pct=75.0, swap_used_mb=0.0, load1=0.1, ncpu=2, majflt_ps=0.0,
                    swap_io_ps=0.0, proc_rd_b=0, proc_wr_b=0, proc_cpu_ms=20.0)
        for i in range(21):                                   # normal ticks, then 14 s of silence
            ev.append(Event(t0 + i, Kind.SYS_SAMPLE, data=dict(sysd), src="procfs"))
        late = dict(sysd, dt=14.0, proc_wr_b=8192, proc_cpu_ms=hog_cpu_ms + 50.0)
        ev.append(Event(t0 + 34, Kind.SYS_SAMPLE, data=late, src="procfs"))
        ev.append(Event(t0 + 34, Kind.PROC_SAMPLE, pid=2770, comm="bb-cpu-hog", src="procfs",
                        data=dict(rss_mb=5.0, cpu_ms=hog_cpu_ms, rd_b=0, wr_b=0, majflt=0, sched_ms=0.0)))
        ev.append(Event(t0 + 34, Kind.PROC_SAMPLE, pid=2733, comm="python3", src="procfs",
                        data=dict(rss_mb=20.0, cpu_ms=50.0, rd_b=0, wr_b=8192, majflt=0, sched_ms=0.0)))
        return ev

    def test_hog_born_in_gap_is_the_culprit_and_8kb_is_not(self):
        ev = self._gap_events()
        t = Trigger(simulate.T0 + 34, "stall", "stall", "recorder tick 13.2s late")
        inc = analyze(ev, t, Config())
        self.assertEqual(inc["primary_dimension"], "cpu")
        self.assertEqual(inc["culprit"]["comm"], "bb-cpu-hog")
        self.assertIn("bb-cpu-hog", inc["headline"])

    def test_confidence_drops_when_the_window_has_a_gap(self):
        ev = self._gap_events()
        t = Trigger(simulate.T0 + 34, "stall", "stall", "x")
        inc = analyze(ev, t, Config())
        self.assertTrue(inc["limitations"]["gaps"])
        self.assertNotEqual(inc["confidence"], "high")

    def test_renamed_process_is_reported_under_its_latest_name(self):
        """A stress worker is first seen as 'python3' and renames itself a moment later."""
        t0 = simulate.T0
        ev = []
        for i in range(12):
            ev.append(Event(t0 + i, Kind.SYS_SAMPLE, data=dict(
                dt=1.0, cpu_pct=5.0, iowait_pct=0.0, mem_total_mb=4000.0, mem_avail_mb=3000.0 - 60 * i,
                mem_avail_pct=70.0, swap_used_mb=0.0, load1=0.1, ncpu=2, majflt_ps=0.0, swap_io_ps=0.0,
                proc_rd_b=0, proc_wr_b=0, proc_cpu_ms=10.0), src="procfs"))
            name = "python3" if i < 3 else "bb-mem-hog"
            ev.append(Event(t0 + i, Kind.PROC_SAMPLE, pid=4242, comm=name, src="procfs",
                            data=dict(rss_mb=20.0 + 60 * i, cpu_ms=5.0, rd_b=0, wr_b=0, majflt=0, sched_ms=0.0)))
        inc = analyze(ev, Trigger(t0 + 11, "mem_avail", "mem", "x"), Config())
        self.assertEqual(inc["culprit"]["comm"], "bb-mem-hog")

    def test_trivial_amounts_name_no_culprit(self):
        ev = self._gap_events(hog_cpu_ms=0.0)
        ev = [e for e in ev if not (e.kind == Kind.PROC_SAMPLE and e.comm == "bb-cpu-hog")]
        t = Trigger(simulate.T0 + 34, "stall", "stall", "x")
        inc = analyze(ev, t, Config())
        self.assertIsNone(inc["culprit"])                     # 8 KB of I/O is not a cause
        self.assertEqual(inc["confidence"], "none")

    def test_process_born_between_ticks_is_counted_from_zero(self):
        import subprocess, sys
        from blackbox.collectors.procfs import ProcfsCollector
        col = ProcfsCollector(Config(use_ebpf=False))
        col.poll(time.time())                                 # baseline tick
        child = subprocess.Popen([sys.executable, "-c", "while True: pass"])
        try:
            time.sleep(1.5)
            evs = col.poll(time.time())
            rows = [e for e in evs if e.kind == Kind.PROC_SAMPLE and e.pid == child.pid]
            self.assertTrue(rows, "a process born since the last tick must still be sampled")
            self.assertGreater(rows[0].data["cpu_ms"], 300.0)
            self.assertFalse([e for e in evs if e.pid == os.getpid()],
                             "the recorder must not report itself")
        finally:
            child.kill(); child.wait()


def _shift(evs, t0):
    d = t0 - simulate.T0
    for e in evs:
        e.ts += d
    return evs


T_GAP = (simulate.T0 + 27.5, simulate.T0 + 33.5)


if __name__ == "__main__":
    unittest.main()
