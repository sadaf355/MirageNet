"""Derive a stable actor key from telemetry instead of trusting a client-supplied field (Phase 12)."""
from __future__ import annotations

import hashlib
import re

_SAFE = re.compile(r"[^A-Za-z0-9._@:\-]")


def _clean(value: str, limit: int) -> str:
    return _SAFE.sub("_", value.strip())[:limit]


def derive_actor_id(*, ip: str | None = None, user: str | None = None, host_id: str | None = None) -> str:
    """Priority: authenticated/OS user on a known host, then source IP, then an explicit unknown bucket.

    The result always fits the 80-character ``events.actor_id`` column.
    """
    if user and host_id:
        return f"user:{_clean(user, 40)}@{_clean(host_id, 20)}"[:80]
    if user:
        return f"user:{_clean(user, 60)}"[:80]
    if ip:
        return f"ip:{_clean(ip, 64)}"[:80]
    if host_id:
        return f"host:{_clean(host_id, 40)}"[:80]
    return "unknown:telemetry"


def user_agent_fingerprint(user_agent: str | None) -> str | None:
    if not user_agent:
        return None
    return hashlib.sha1(user_agent.encode("utf-8", "ignore")).hexdigest()[:10]
