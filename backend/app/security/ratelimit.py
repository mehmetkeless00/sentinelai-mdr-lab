"""Sliding-window rate limiter, in memory. Correct for one API process only: several
replicas would each keep their own counters (documented in docs/SECURITY.md)."""

import threading
import time
from collections import deque

from app.errors import RateLimited


class RateLimiter:
    MAX_KEYS = 10_000

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, seconds: float = 60.0) -> None:
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > self.MAX_KEYS:
                self._hits = {k: q for k, q in self._hits.items() if q and q[-1] > now - seconds}
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= now - seconds:
                hits.popleft()
            if len(hits) >= limit:
                raise RateLimited("Too many requests. Try again in a minute.")
            hits.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = RateLimiter()
