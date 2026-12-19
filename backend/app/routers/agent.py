"""Host agent API (Phase 11): manifest of decoy files to plant, file-access event ingest, heartbeat."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ApiKey, Decoy, HoneyAccount, Node
from app.security import Principal, require_sensor
from app.services.identity import derive_actor_id
from app.services.sensor_pipeline.record import record_event

router = APIRouter(prefix="/api/agent", tags=["agent"])
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._ -]")
EVENT_TYPE = {"open": "file_read", "read": "file_read", "access": "file_read",
              "modify": "file_modify", "delete": "file_delete", "rename": "file_move"}


class AgentEvent(BaseModel):
    decoy_id: str | None = None
    token: str | None = None
    action: str = Field(pattern="^(open|read|access|modify|delete|rename)$")
    timestamp: datetime | None = None
    user: str | None = Field(default=None, max_length=80)
    process: str | None = Field(default=None, max_length=120)
    pid: int | None = None
    path: str | None = Field(default=None, max_length=400)


class AgentEventBatch(BaseModel):
    events: list[AgentEvent] = Field(min_length=1, max_length=100)


class Heartbeat(BaseModel):
    version: str = Field(default="unknown", max_length=40)
    hostname: str = Field(default="", max_length=120)
    platform: str = Field(default="", max_length=60)
    watching: int = 0


def resolve_host(principal: Principal, host_id: str | None, db: Session) -> str:
    bound = principal.host_id
    if bound and host_id and host_id != bound:
        raise HTTPException(status_code=403, detail="API key is bound to a different host")
    resolved = bound or host_id
    if not resolved:
        raise HTTPException(status_code=400, detail="host_id is required (API key is not host-bound)")
    if db.get(Node, resolved) is None:
        raise HTTPException(status_code=404, detail="host_id is not part of the network")
    return resolved


def _safe(name: str) -> str:
    cleaned = _SAFE_NAME.sub("_", name).strip(" .")[:120]
    return cleaned or "file"


def _body(decoy: Decoy) -> str:
    content = decoy.content or {}
    body = content.get("body")
    return body if isinstance(body, str) and body else json.dumps(content, indent=2, ensure_ascii=False)


@router.get("/manifest")
def manifest(host_id: str | None = None, principal: Principal = Depends(require_sensor), db: Session = Depends(get_db)):
    host = resolve_host(principal, host_id, db)
    files, used = [], set()
    for decoy in db.query(Decoy).filter(Decoy.host_id == host, Decoy.status == "deployed").order_by(Decoy.name).all():
        rel = f"{_safe(decoy.decoy_type)}/{_safe(decoy.name)}"
        if rel in used:
            rel = f"{_safe(decoy.decoy_type)}/{decoy.id[-6:]}_{_safe(decoy.name)}"
        used.add(rel)
        text = _body(decoy)
        files.append({"id": decoy.id, "token": decoy.token, "type": decoy.decoy_type, "relpath": rel,
                      "content": text, "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()})
    honey = [{"username": h.username, "service": h.service}
             for h in db.query(HoneyAccount).filter(HoneyAccount.active.is_(True)).all()
             if h.host_id in (None, host)]
    return {"host_id": host, "generated_at": datetime.now(timezone.utc).isoformat(),
            "poll_seconds": 60, "files": files, "honey_accounts": honey}


def _event_time(ts: datetime | None) -> datetime | None:
    if ts is None:
        return None
    ts = ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    return ts if now - timedelta(hours=24) <= ts <= now + timedelta(minutes=5) else None


@router.post("/events")
async def ingest_events(payload: AgentEventBatch, host_id: str | None = None,
                        principal: Principal = Depends(require_sensor), db: Session = Depends(get_db)):
    host = resolve_host(principal, host_id, db)
    results = []
    for ev in payload.events:
        decoy = None
        if ev.decoy_id:
            decoy = db.get(Decoy, ev.decoy_id)
        elif ev.token:
            decoy = db.query(Decoy).filter(Decoy.token == ev.token).first()
        if decoy is None or decoy.host_id != host:
            results.append({"ok": False, "error": "decoy not found on this host"})
            continue
        event_type = EVENT_TYPE[ev.action]
        try:
            result = await record_event(
                event_type=event_type, actor_id=derive_actor_id(user=ev.user, host_id=host), host_id=host,
                decoy_id=decoy.id, token=None,
                action="read" if event_type == "file_read" else ev.action,
                credential_used=False, breadcrumb_step=1, benign=False,
                metadata={"source": "agent", "simulated": False, "agent": principal.name, "user": ev.user,
                          "process": ev.process, "pid": ev.pid, "path": ev.path, "raw_action": ev.action,
                          "decoy_name": decoy.name, "decoy_type": decoy.decoy_type},
                simulated_timestamp=_event_time(ev.timestamp), db=db, decoy_sensitive=True)
        except ValueError as exc:
            results.append({"ok": False, "error": str(exc)})
            continue
        alert = result.get("alert") or {}
        results.append({"ok": True, "alert_id": alert.get("id"), "severity": alert.get("severity"),
                        "deduplicated": alert.get("deduplicated", False)})
    return {"accepted": sum(1 for r in results if r["ok"]), "results": results}


@router.post("/heartbeat")
def heartbeat(payload: Heartbeat, principal: Principal = Depends(require_sensor), db: Session = Depends(get_db)):
    if principal.api_key_id:
        row = db.get(ApiKey, principal.api_key_id)
        if row is not None:
            row.meta = {**(row.meta or {}), **payload.model_dump(), "last_heartbeat": datetime.now(timezone.utc).isoformat()}
            db.commit()
    return {"ok": True}
