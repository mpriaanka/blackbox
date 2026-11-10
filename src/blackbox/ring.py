"""The 'tape' of the flight recorder.

MemRing  - last N seconds in RAM, used for instant incident analysis.
DiskLog  - rolling JSONL segments on disk, written by a background thread so a
           saturated disk can never stall the sampler. The log survives a hang,
           a power cut or a reboot, so `blackbox analyze` can reconstruct what
           happened *after the fact* (the actual "black box" property).
"""
from __future__ import annotations

import os
import queue
import threading
import time
from collections import deque
from pathlib import Path
from typing import Iterable, Iterator

from .schema import Event


class MemRing:
    def __init__(self, seconds: float):
        self.seconds = seconds
        self._d: deque[Event] = deque()

    def extend(self, events: Iterable[Event]) -> None:
        self._d.extend(events)
        if self._d:
            cutoff = self._d[-1].ts - self.seconds
            while self._d and self._d[0].ts < cutoff:
                self._d.popleft()

    def window(self, t0: float, t1: float) -> list[Event]:
        return [e for e in self._d if t0 <= e.ts <= t1]

    def __len__(self) -> int:
        return len(self._d)


class DiskLog:
    def __init__(self, data_dir: str, segment_bytes: int, max_segments: int, max_queue: int = 2000):
        self.dir = Path(data_dir) / "log"
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.dir, 0o700)
        self.segment_bytes = segment_bytes
        self.max_segments = max_segments
        # Bounded: if the disk is so slow that the writer falls behind, we DROP
        # batches (and count them) instead of growing RAM - the recorder must
        # never make an incident worse (NFR-03).
        self._q: queue.Queue = queue.Queue(maxsize=max_queue)
        self.dropped = 0                 # events dropped because the writer was behind
        self._stopping = False
        self._fh = None
        self._size = 0
        self._thread = threading.Thread(target=self._run, name="bb-disklog", daemon=True)

    # -- public ------------------------------------------------------------
    def start(self) -> None:
        self._thread.start()

    def write(self, events: list[Event]) -> None:
        if events:
            try:
                self._q.put_nowait(events)   # never blocks the sampler
            except queue.Full:
                self.dropped += len(events)

    def close(self) -> None:
        self._stopping = True
        try:
            self._q.put(None, timeout=2)
        except queue.Full:
            pass
        self._thread.join(timeout=5)

    # -- reading (static: used by post-mortem analysis) --------------------
    @staticmethod
    def segments(data_dir: str) -> list[Path]:
        return sorted((Path(data_dir) / "log").glob("seg-*.jsonl"))

    @staticmethod
    def read_events(data_dir: str, since: float | None = None) -> Iterator[Event]:
        for seg in DiskLog.segments(data_dir):
            try:
                with open(seg, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        try:
                            ev = Event.from_json(line)
                        except (ValueError, KeyError):
                            continue     # torn last line after a crash
                        if since is None or ev.ts >= since:
                            yield ev
            except OSError:
                continue

    # -- writer thread -----------------------------------------------------
    def _open_segment(self) -> None:
        if self._fh:
            self._fh.close()
        path = self.dir / f"seg-{int(time.time() * 1000):015d}.jsonl"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self._fh = os.fdopen(fd, "a", encoding="utf-8", buffering=1 << 16)
        self._size = 0
        segs = self.segments(str(self.dir.parent))
        for old in segs[: max(0, len(segs) - self.max_segments)]:
            try:
                old.unlink()
            except OSError:
                pass

    def _run(self) -> None:
        last_sync = time.monotonic()
        self._open_segment()
        while True:
            try:
                batch = self._q.get(timeout=1.0)
            except queue.Empty:
                if self._stopping:
                    break
                continue
            if batch is None:
                break
            try:
                for ev in batch:
                    line = ev.to_json() + "\n"
                    self._fh.write(line)
                    self._size += len(line)
                self._fh.flush()
                if time.monotonic() - last_sync > 2.0:
                    os.fsync(self._fh.fileno())
                    last_sync = time.monotonic()
                if self._size >= self.segment_bytes:
                    self._open_segment()
            except OSError:
                time.sleep(0.5)          # disk full / IO error: keep recording in RAM
        try:
            self._fh.flush()
            os.fsync(self._fh.fileno())
            self._fh.close()
        except OSError:
            pass
