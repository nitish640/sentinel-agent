"""Per-key token-bucket rate limiter for the HTTP server (stdlib only).

Protects a VPS-exposed dashboard/API from request floods. Keys are client
IPs; buckets refill continuously. A limit of 0 disables limiting (the
localhost default stays usable), anything else is requests per minute
with a burst allowance of one minute's worth.
"""
from __future__ import annotations

import threading
import time


class RateLimiter:
    def __init__(self, per_minute: int = 600):
        self.per_minute = max(0, int(per_minute))
        self._buckets: dict[str, tuple[float, float]] = {}  # key -> (tokens, ts)
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> tuple[bool, int]:
        """(allowed, retry_after_seconds)."""
        if self.per_minute == 0:
            return True, 0
        now = time.monotonic() if now is None else now
        rate = self.per_minute / 60.0
        with self._lock:
            tokens, ts = self._buckets.get(key, (float(self.per_minute), now))
            tokens = min(float(self.per_minute), tokens + (now - ts) * rate)
            if tokens >= 1.0:
                self._buckets[key] = (tokens - 1.0, now)
                return True, 0
            self._buckets[key] = (tokens, now)
            retry = int((1.0 - tokens) / rate) + 1
            # Bound memory: drop fully-refilled idle buckets occasionally.
            if len(self._buckets) > 4096:
                self._buckets = {k: v for k, v in self._buckets.items()
                                 if now - v[1] < 3600}
            return False, retry
