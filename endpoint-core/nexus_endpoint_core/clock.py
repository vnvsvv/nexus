"""A5-2 clock offset from heartbeat round trips. Pure arithmetic over two injected clocks: no I/O.

``offset_ms = endpoint_clock - server_clock`` (positive: the endpoint is ahead), the sign the merged correlator subtracts.
For one round trip with endpoint UTC ``t0`` (before send) and ``t1`` (after receipt) and the server's ``ts``:
``offset = (t0 + t1) / 2 - ts``. The round-trip time comes from the monotonic clock, never from ``t1 - t0``.

A wall-clock step is seen as a change of (wall - monotonic) larger than ``STEP_MS`` and invalidates EVERY sample: the old
offsets describe a clock that no longer exists. No measurement precision is claimed (``rtt / 2`` is only the theoretical
symmetric-path bound).
"""
from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

STEP_MS = 200.0
MAX_AGE_S = 300.0
MAX_RTT_MS = 1000.0
WINDOW = 8


@dataclass(frozen=True)
class Probe:
    """Both clocks read together."""

    wall_ms: float
    monotonic_s: float

    @property
    def skew_ms(self) -> float:
        return self.wall_ms - self.monotonic_s * 1000.0


@dataclass(frozen=True)
class _Sample:
    offset_ms: float
    rtt_ms: float
    at: Probe


class ClockOffset:
    """At most ``WINDOW`` fresh samples; ``value()`` is the offset of the one with the smallest round trip, or ``None``."""

    def __init__(self, *, wall_ms: Callable[[], float] | None = None, monotonic: Callable[[], float] | None = None) -> None:
        self._wall_ms = wall_ms or (lambda: time.time() * 1000.0)
        self._monotonic = monotonic or time.monotonic
        self._samples: deque[_Sample] = deque(maxlen=WINDOW)
        self._lock = threading.Lock()           # the heartbeat writes, the runtime's stats() may read from another thread

    def probe(self) -> Probe:
        return Probe(self._wall_ms(), self._monotonic())

    def _prune(self, now: Probe) -> None:
        if self._samples and abs(now.skew_ms - self._samples[-1].at.skew_ms) > STEP_MS:
            self._samples.clear()
        while self._samples and now.monotonic_s - self._samples[0].at.monotonic_s > MAX_AGE_S:
            self._samples.popleft()

    def add(self, sent: Probe, server_ms: float) -> bool:
        """Record the round trip that started at ``sent`` and was answered now. False if it is not usable."""
        received = self.probe()
        rtt = (received.monotonic_s - sent.monotonic_s) * 1000.0
        with self._lock:
            self._prune(received)
            if rtt > MAX_RTT_MS or abs(received.skew_ms - sent.skew_ms) > STEP_MS:    # too slow, or a step mid-request
                return False
            self._samples.append(_Sample((sent.wall_ms + received.wall_ms) / 2.0 - server_ms, rtt, received))
        return True

    def value(self) -> float | None:
        """The current offset in milliseconds. Checks for a step and for expiry first, so call it (or ``add``) every tick."""
        now = self.probe()
        with self._lock:
            self._prune(now)
            if not self._samples:
                return None
            return round(min(self._samples, key=lambda s: s.rtt_ms).offset_ms, 1)
