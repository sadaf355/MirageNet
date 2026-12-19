"""Benign-actor allow-list matching (Phase 12).

Matching logic is pure (no database) so it can be unit tested; ``find_allowlist_match`` is the thin
DB wrapper used by the sensor pipeline.
"""
from __future__ import annotations

import fnmatch
import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone

KINDS = ("actor", "ip", "cidr", "user", "user_agent", "process")

# Link-preview and mail-security bots that routinely "click" canary URLs. Read-only, shown in the UI.
BUILTIN_USER_AGENT_PATTERNS = (
    "slackbot*", "*googleimageproxy*", "*microsoft office*", "*ms-office*", "facebookexternalhit*",
    "twitterbot*", "linkedinbot*", "whatsapp*", "skypeuripreview*", "*proofpoint*", "*mimecast*",
)


@dataclass
class Entry:
    id: str
    kind: str
    value: str
    note: str = ""
    expires_at: datetime | None = None
    active: bool = True


def escape_fnmatch(text: str) -> str:
    """Escape fnmatch metacharacters so a literal value can be stored as an exact-match pattern."""
    return "".join(f"[{c}]" if c in "*?[" else c for c in text)


def validate_entry(kind: str, value: str) -> str:
    kind = (kind or "").strip().lower()
    value = (value or "").strip()
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {', '.join(KINDS)}")
    if not value or len(value) > 240:
        raise ValueError("value must be 1-240 characters")
    if kind == "ip":
        value = str(ipaddress.ip_address(value))
    elif kind == "cidr":
        value = str(ipaddress.ip_network(value, strict=False))
    elif kind in {"user_agent", "process"} and value.strip("*?") == "":
        raise ValueError("pattern must contain literal characters")
    return value


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _matches(kind: str, value: str, *, actor_id, ip, user, user_agent, process) -> bool:
    try:
        if kind == "actor":
            return bool(actor_id) and actor_id == value
        if kind == "ip":
            return bool(ip) and ipaddress.ip_address(ip) == ipaddress.ip_address(value)
        if kind == "cidr":
            return bool(ip) and ipaddress.ip_address(ip) in ipaddress.ip_network(value, strict=False)
        if kind == "user":
            return bool(user) and user.lower() == value.lower()
        if kind == "user_agent":
            return bool(user_agent) and fnmatch.fnmatchcase(user_agent.lower(), value.lower())
        if kind == "process":
            return bool(process) and fnmatch.fnmatchcase(process.lower().rsplit("/", 1)[-1], value.lower())
    except ValueError:
        return False
    return False


def find_match(entries, *, actor_id=None, ip=None, user=None, user_agent=None, process=None,
               now: datetime | None = None, include_builtin: bool = True) -> dict | None:
    now = now or datetime.now(timezone.utc)
    for entry in entries:
        expires = _aware(entry.expires_at)
        if not entry.active or (expires and expires <= now):
            continue
        if _matches(entry.kind, entry.value, actor_id=actor_id, ip=ip, user=user,
                    user_agent=user_agent, process=process):
            return {"kind": entry.kind, "value": entry.value, "id": entry.id, "builtin": False, "note": entry.note}
    if include_builtin and user_agent:
        for pattern in BUILTIN_USER_AGENT_PATTERNS:
            if _matches("user_agent", pattern, actor_id=None, ip=None, user=None, user_agent=user_agent, process=None):
                return {"kind": "user_agent", "value": pattern, "id": None, "builtin": True,
                        "note": "Built-in link-preview / mail-scanner pattern"}
    return None


def find_allowlist_match(db, *, actor_id=None, ip=None, user=None, user_agent=None, process=None,
                         now: datetime | None = None) -> dict | None:
    from app.config import settings
    from app.models import AllowlistEntry

    rows = db.query(AllowlistEntry).filter(AllowlistEntry.active.is_(True)).all()
    entries = [Entry(r.id, r.kind, r.value, r.note, r.expires_at, r.active) for r in rows]
    return find_match(entries, actor_id=actor_id, ip=ip, user=user, user_agent=user_agent, process=process,
                      now=now, include_builtin=settings.builtin_ua_allowlist)
