"""Collector contract. One collector = one data source on one OS.

`poll(now, dt)` is called once per tick and returns common-format Events.
Collectors must never raise out of poll(); a broken source must not kill the
recorder (the whole point is to survive bad systems)."""
from __future__ import annotations

from typing import Protocol

from ..schema import Event


class CollectorUnavailable(Exception):
    """Raised by a collector's constructor when it can't run on this machine."""


class Collector(Protocol):
    name: str

    def poll(self, now: float, dt: float) -> list[Event]: ...
    def close(self) -> None: ...
