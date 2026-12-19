"""sensor_pipeline/alert.py — Alert creation and decoy-rotation logic.

Extracted from sensors.py. No FastAPI imports.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy.orm import Session as DBSession

from app.config import settings
from app.models import Alert, Decoy, Event, Incident
from app.services.sensor_pipeline.incident import attach_event_to_incident


def create_alert(
    *,
    db: DBSession,
    event: Event,
    event_id: str,
    evidence: dict,
    actor_id: str,
    actor_session,
    host_id: str,
    now: datetime,
    confidence: float,
    severity: str,
    action: str,
    decoy: Decoy | None,
    token_reuse: bool,
    is_benign: bool,
    run_id: str | None,
    rotate_threshold: float = 0.80,
) -> tuple[Alert, dict | None]:
    """Create an alert, attach to incident, maybe rotate decoy. Returns (alert, rotation_dict | None)."""
    # Phase 12: collapse repeat touches from real sensors (simulator runs stay one-alert-per-event).
    dedup_key = None
    if evidence.get("simulated", True) is False and settings.dedup_window_seconds > 0:
        meta = evidence.get("metadata") or {}
        target = (decoy.id if decoy else None) or meta.get("canary_id") or meta.get("honey_account_id") or meta.get("path") or action
        dedup_key = f"{actor_id}|{host_id}|{target}|{action}"
        existing = _find_recent_duplicate(db, dedup_key, now)
        if existing is not None:
            count = int((existing.evidence or {}).get("repeat_count", 1)) + 1
            existing.evidence = {**(existing.evidence or {}), "repeat_count": count, "last_seen": now.isoformat()}
            if confidence > existing.confidence:
                existing.confidence, existing.severity = confidence, severity
            evidence["deduplicated_into"] = existing.id
            attach_event_to_incident(db, actor_session.id, run_id, event, existing, severity)
            existing.deduplicated = True  # transient flag read by record_event
            return existing, None

    if token_reuse:
        alert_title = f"Token reuse: {decoy.name}"
    elif is_benign:
        alert_title = f"Benign allow-listed activity: {action}"
    elif decoy:
        alert_title = f"Synthetic decoy {action}: {decoy.name}"
    else:
        alert_title = f"Sensor signal: {event.event_type}"

    alert = Alert(
        id=f"alr-{uuid4().hex[:16]}",
        title=alert_title,
        severity=severity,
        confidence=confidence,
        host_id=host_id,
        status="open",
        timestamp=now,
        evidence={**evidence, "event_id": event_id, "dedup_key": dedup_key, "repeat_count": 1},
    )
    db.add(alert)
    db.flush()
    attach_event_to_incident(db, actor_session.id, run_id, event, alert, severity)

    rotation = None
    if decoy is not None and decoy.status == "deployed" and confidence >= rotate_threshold and not is_benign:
        rotation = maybe_rotate(db, decoy, event, alert, confidence, rotate_threshold)

    return alert, rotation


def maybe_rotate(
    db: DBSession,
    decoy: Decoy,
    event: Event,
    alert: Alert,
    confidence: float,
    threshold: float = 0.80,
) -> dict | None:
    """Burn the touched decoy and deploy a fresh replacement. Returns rotation metadata or None."""
    from app.services.forge import rotate_decoy, serialize_decoy
    replacement = rotate_decoy(db, decoy, commit=False)
    rotation = {
        "trigger": "high_confidence_touch",
        "threshold": threshold,
        "confidence": round(confidence, 4),
        "burned_decoy_id": decoy.id,
        "burned_token": decoy.token,
        "replacement": serialize_decoy(replacement),
        "automatic": True,
        "synthetic_only": True,
    }
    # Keep the incident timeline in sync
    incident = next(
        (i for i in db.query(Incident).all()
         if event.id in ((i.evidence or {}).get("event_ids", []))),
        None,
    )
    if incident:
        story = dict(incident.evidence or {})
        for item in story.get("timeline", []):
            if item.get("id") == event.id:
                item["evidence"] = event.evidence
        incident.evidence = story
    return rotation


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _find_recent_duplicate(db: DBSession, dedup_key: str, now: datetime) -> Alert | None:
    cutoff = now - timedelta(seconds=settings.dedup_window_seconds)
    for candidate in db.query(Alert).order_by(Alert.timestamp.desc()).limit(200).all():
        if _aware(candidate.timestamp) < cutoff:
            break
        if candidate.status == "open" and (candidate.evidence or {}).get("dedup_key") == dedup_key:
            return candidate
    return None
