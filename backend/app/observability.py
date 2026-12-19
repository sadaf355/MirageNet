"""Structured logging, request IDs and a dependency-free Prometheus exposition (Phase 10)."""
from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from collections import defaultdict

_LABEL_ESCAPES = str.maketrans({"\\": "\\\\", '"': '\\"', "\n": "\\n"})
BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)) + "Z",
                   "level": record.levelname, "logger": record.name, "msg": record.getMessage()}
        for key in ("request_id", "method", "path", "status", "duration_ms"):
            if hasattr(record, key):
                payload[key] = getattr(record, key)
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def setup_logging(level: str = "INFO", json_logs: bool = False) -> None:
    root = logging.getLogger()
    root.setLevel(level.upper())
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter() if json_logs else logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    root.handlers[:] = [handler]


def new_request_id() -> str:
    return uuid.uuid4().hex[:16]


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[tuple, float] = defaultdict(float)
        self._hist: dict[tuple, list[float]] = {}

    def inc(self, name: str, labels: dict | None = None, value: float = 1.0) -> None:
        key = (name, tuple(sorted((labels or {}).items())))
        with self._lock:
            self._counters[key] += value

    def observe(self, name: str, seconds: float, labels: dict | None = None) -> None:
        key = (name, tuple(sorted((labels or {}).items())))
        with self._lock:
            row = self._hist.setdefault(key, [0.0] * (len(BUCKETS) + 2))  # buckets..., +Inf, sum
            for i, bound in enumerate(BUCKETS):
                if seconds <= bound:
                    row[i] += 1
            row[len(BUCKETS)] += 1
            row[len(BUCKETS) + 1] += seconds

    @staticmethod
    def _fmt(labels: tuple, extra: tuple = ()) -> str:
        pairs = list(labels) + list(extra)
        if not pairs:
            return ""
        return "{" + ",".join(f'{k}="{str(v).translate(_LABEL_ESCAPES)}"' for k, v in pairs) + "}"

    def render(self) -> str:
        lines: list[str] = []
        with self._lock:
            for name in sorted({k[0] for k in self._counters}):
                lines.append(f"# TYPE {name} counter")
                for (n, labels), value in sorted(self._counters.items()):
                    if n == name:
                        lines.append(f"{n}{self._fmt(labels)} {value:g}")
            for name in sorted({k[0] for k in self._hist}):
                lines.append(f"# TYPE {name} histogram")
                for (n, labels), row in sorted(self._hist.items()):
                    if n != name:
                        continue
                    for i, bound in enumerate(BUCKETS):
                        lines.append(f"{n}_bucket{self._fmt(labels, (('le', bound),))} {row[i]:g}")
                    lines.append(f"{n}_bucket{self._fmt(labels, (('le', '+Inf'),))} {row[len(BUCKETS)]:g}")
                    lines.append(f"{n}_sum{self._fmt(labels)} {row[len(BUCKETS) + 1]:.6f}")
                    lines.append(f"{n}_count{self._fmt(labels)} {row[len(BUCKETS)]:g}")
        return "\n".join(lines) + "\n"


metrics = Metrics()
