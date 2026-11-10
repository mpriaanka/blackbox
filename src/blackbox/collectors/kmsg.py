"""Kernel log collector: catches OOM-killer decisions from /dev/kmsg.

Works without eBPF and also tells us the victim's RSS at death. Needs root
(or dmesg_restrict=0). Reads only NEW messages (seeks to the end first)."""
from __future__ import annotations

import errno
import os
import re

from ..schema import Event, Kind
from .base import CollectorUnavailable

_KILL = re.compile(r"[Kk]illed process (\d+) \((.{1,64}?)\)(?:.*?anon-rss:(\d+)kB)?")


def parse_kmsg_record(rec: str) -> Event | None:
    """Pure function, unit-tested. `rec` is one /dev/kmsg record."""
    _, _, msg = rec.partition(";")
    m = _KILL.search(msg)
    if not m:
        return None
    data = {"src": "kmsg"}
    if m.group(3):
        data["rss_mb"] = round(int(m.group(3)) / 1024, 1)
    return Event(0.0, Kind.OOM_KILL, int(m.group(1)), m.group(2), data, src="kmsg")


class KmsgCollector:
    name = "kmsg"

    def __init__(self, path: str = "/dev/kmsg", seek_end: bool = True):
        try:
            self.fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        except OSError as e:
            raise CollectorUnavailable(f"cannot open {path}: {e.strerror}")
        if seek_end:
            try:
                os.lseek(self.fd, 0, os.SEEK_END)
            except OSError:
                pass

    def close(self) -> None:
        try:
            os.close(self.fd)
        except OSError:
            pass

    def poll(self, now: float, dt: float) -> list[Event]:
        out: list[Event] = []
        for _ in range(500):
            try:
                rec = os.read(self.fd, 8192).decode("utf-8", "replace")
            except BlockingIOError:
                break
            except OSError as e:
                if e.errno == errno.EPIPE:      # ring buffer overwrote our position
                    continue
                break
            ev = parse_kmsg_record(rec)
            if ev:
                ev.ts = now
                out.append(ev)
        return out
