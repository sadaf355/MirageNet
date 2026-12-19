"""Detection tuning (Phase 12): scoring weights, allow-list management, analyst feedback."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Alert, AlertFeedback, AllowlistEntry
from app.security import Principal, require_admin, require_analyst, require_viewer
from app.services.allowlist import BUILTIN_USER_AGENT_PATTERNS, KINDS, escape_fnmatch, validate_entry
from app.services.feedback import suggest_weights
from app.services.notifications import (
    dispatch_alert_sync,
    get_delivery_log,
    get_notification_config,
    public_notification_config,
    set_notification_config,
)
from app.services.scoring_config import DEFAULTS, get_scoring_config, reset_scoring_config, set_scoring_config

router = APIRouter(tags=["tuning"])
VERDICTS = ("true_positive", "false_positive", "benign_expected")
STATUS_FOR = {"true_positive": "confirmed", "false_positive": "false_positive", "benign_expected": "benign_expected"}


# ------------------------------------------------------------------ scoring ------------------

@router.get("/api/settings/scoring")
def read_scoring(_: Principal = Depends(require_viewer), db: Session = Depends(get_db)):
    return {"config": get_scoring_config(db), "defaults": DEFAULTS}


@router.put("/api/settings/scoring")
def write_scoring(payload: dict, principal: Principal = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        return {"config": set_scoring_config(db, payload, principal.name), "defaults": DEFAULTS}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/api/settings/scoring/reset")
def restore_scoring(_: Principal = Depends(require_admin), db: Session = Depends(get_db)):
    return {"config": reset_scoring_config(db), "defaults": DEFAULTS}


@router.get("/api/settings/scoring/suggestion")
def scoring_suggestion(_: Principal = Depends(require_analyst), db: Session = Depends(get_db)):
    rows = db.query(AlertFeedback).all()
    samples = [{"verdict": r.verdict, "factors": r.factors or {}} for r in rows]
    return suggest_weights(samples, get_scoring_config(db))


# ------------------------------------------------------------------ allow-list ---------------

class AllowlistCreate(BaseModel):
    kind: str
    value: str = Field(min_length=1, max_length=240)
    note: str = Field(default="", max_length=240)
    expires_hours: int | None = Field(default=None, ge=1, le=24 * 365)


def _ser_entry(e: AllowlistEntry) -> dict:
    return {"id": e.id, "kind": e.kind, "value": e.value, "note": e.note, "created_by": e.created_by,
            "created_at": e.created_at.isoformat(), "active": e.active, "builtin": False,
            "expires_at": e.expires_at.isoformat() if e.expires_at else None}


@router.get("/api/allowlist")
def list_allowlist(_: Principal = Depends(require_viewer), db: Session = Depends(get_db)):
    custom = [_ser_entry(e) for e in db.query(AllowlistEntry).filter(AllowlistEntry.active.is_(True))
              .order_by(AllowlistEntry.created_at.desc()).all()]
    builtin = [{"id": None, "kind": "user_agent", "value": p, "note": "Built-in link-preview / mail-scanner pattern",
                "builtin": True, "active": True, "expires_at": None} for p in BUILTIN_USER_AGENT_PATTERNS]
    return {"kinds": list(KINDS), "entries": custom, "builtin": builtin}


def _create_entry(db: Session, kind: str, value: str, note: str, who: str, expires_hours: int | None) -> AllowlistEntry:
    value = validate_entry(kind, value)
    row = AllowlistEntry(id=f"alw-{uuid4().hex[:12]}", kind=kind.strip().lower(), value=value, note=note,
                         created_by=who,
                         expires_at=datetime.now(timezone.utc) + timedelta(hours=expires_hours) if expires_hours else None)
    db.add(row)
    db.commit()
    return row


@router.post("/api/allowlist", status_code=201)
def add_allowlist(payload: AllowlistCreate, principal: Principal = Depends(require_analyst), db: Session = Depends(get_db)):
    try:
        return _ser_entry(_create_entry(db, payload.kind, payload.value, payload.note, principal.name, payload.expires_hours))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.delete("/api/allowlist/{entry_id}")
def remove_allowlist(entry_id: str, _: Principal = Depends(require_analyst), db: Session = Depends(get_db)):
    row = db.get(AllowlistEntry, entry_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Allow-list entry not found")
    row.active = False
    db.commit()
    return {"id": row.id, "active": False}


# ------------------------------------------------------------------ feedback -----------------

class FeedbackIn(BaseModel):
    verdict: str
    note: str = Field(default="", max_length=500)
    allowlist_kind: str | None = None          # ip | actor | user_agent | user | process
    allowlist_expires_hours: int | None = Field(default=None, ge=1, le=24 * 365)


def _allowlist_value(kind: str, alert: Alert) -> str | None:
    ev = alert.evidence or {}
    meta = ev.get("metadata") or {}
    value = {"ip": ev.get("source_ip") or meta.get("source_ip"), "actor": ev.get("actor_id"),
             "user": meta.get("user"), "process": meta.get("process"), "user_agent": ev.get("user_agent") or meta.get("user_agent")}.get(kind)
    return escape_fnmatch(value) if value and kind in {"user_agent", "process"} else value


@router.post("/api/alerts/{alert_id}/feedback")
def submit_feedback(alert_id: str, payload: FeedbackIn, principal: Principal = Depends(require_analyst),
                    db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    if payload.verdict not in VERDICTS:
        raise HTTPException(status_code=422, detail=f"verdict must be one of {', '.join(VERDICTS)}")
    ev = alert.evidence or {}
    factors = {"D": ev.get("decoy_sensitivity", 0.0), "N": ev.get("actor_novelty", 0.0),
               "U": ev.get("credential_evidence", 0.0), "P": ev.get("breadcrumb_progress", 0.0)}
    allow_row = None
    if payload.allowlist_kind:
        if payload.verdict == "true_positive":
            raise HTTPException(status_code=422, detail="Cannot allow-list an alert marked true_positive")
        value = _allowlist_value(payload.allowlist_kind, alert)
        if not value:
            raise HTTPException(status_code=422, detail=f"Alert has no '{payload.allowlist_kind}' to allow-list")
        try:
            allow_row = _create_entry(db, payload.allowlist_kind, value, f"From alert {alert.id}: {payload.note}"[:240],
                                      principal.name, payload.allowlist_expires_hours)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    row = db.query(AlertFeedback).filter(AlertFeedback.alert_id == alert_id).first()
    if row is None:
        row = AlertFeedback(id=f"fbk-{uuid4().hex[:12]}", alert_id=alert_id, verdict=payload.verdict, note=payload.note,
                            created_by=principal.name, factors=factors)
        db.add(row)
    else:
        row.verdict, row.note, row.created_by, row.factors = payload.verdict, payload.note, principal.name, factors
    alert.status = STATUS_FOR[payload.verdict]
    alert.evidence = {**ev, "feedback": {"verdict": payload.verdict, "by": principal.name, "note": payload.note}}
    db.commit()
    return {"alert_id": alert_id, "verdict": payload.verdict, "status": alert.status,
            "allowlist_entry": _ser_entry(allow_row) if allow_row else None}


@router.get("/api/alerts/{alert_id}/feedback")
def read_feedback(alert_id: str, _: Principal = Depends(require_viewer), db: Session = Depends(get_db)):
    row = db.query(AlertFeedback).filter(AlertFeedback.alert_id == alert_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="No feedback recorded")
    return {"alert_id": alert_id, "verdict": row.verdict, "note": row.note, "created_by": row.created_by,
            "created_at": row.created_at.isoformat()}


# ------------------------------------------------------------------ notifications ------------

@router.get("/api/settings/notifications")
def read_notifications(_: Principal = Depends(require_admin), db: Session = Depends(get_db)):
    return {
        "config": public_notification_config(get_notification_config(db)),
        "deliveries": get_delivery_log(),
    }


@router.put("/api/settings/notifications")
def write_notifications(payload: dict, principal: Principal = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        cfg = set_notification_config(db, payload, principal.name)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {
        "config": public_notification_config(cfg),
        "deliveries": get_delivery_log(),
    }


@router.post("/api/settings/notifications/test")
async def send_test_notification(principal: Principal = Depends(require_admin), db: Session = Depends(get_db)):
    cfg = get_notification_config(db)
    if not (cfg.get("webhook_url") or cfg.get("slack_webhook_url")):
        raise HTTPException(status_code=422, detail="Configure a webhook URL or Slack webhook URL first")
    test_payload = {
        "id": f"test-{uuid4().hex[:8]}",
        "title": "MirageNet test notification",
        "severity": "high",
        "confidence": 0.95,
        "host_id": "web-01",
        "actor": principal.name,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "test",
    }
    results = await run_in_threadpool(dispatch_alert_sync, cfg, test_payload)
    return {"results": results, "deliveries": get_delivery_log()}
