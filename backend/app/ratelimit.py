"""Small in-process sliding-window rate limiter (Phase 10).

Good enough for a single API process; put a reverse proxy / WAF rate limit in front for
multi-instance deployments (see docs/DEPLOY.md).
"""
from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Callable


class SlidingWindowLimiter:
    def __init__(self, max_events: int, window_seconds: float = 60.0, clock: Callable[[], float] = time.monotonic):
        self.max_events = max_events
        self.window = window_seconds
        self._clock = clock
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = self._clock()
        hits = self._hits[key]
        cutoff = now - self.window
        while hits and hits[0] <= cutoff:
            hits.popleft()
        if len(hits) >= self.max_events:
            return False
        hits.append(now)
        return True

    def retry_after(self, key: str) -> int:
        hits = self._hits.get(key)
        if not hits:
            return 0
        return max(1, int(hits[0] + self.window - self._clock()) + 1)

    def reset(self) -> None:
        self._hits.clear()

    def sweep(self) -> None:
        """Drop empty keys so a long-running process does not grow without bound."""
        now = self._clock()
        for key in [k for k, v in self._hits.items() if not v or v[-1] <= now - self.window]:
            del self._hits[key]
