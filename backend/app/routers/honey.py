"""Honey accounts and extra honey endpoints (Phase 11)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import Decoy, Event, HoneyAccount, Node
from app.netutil import client_ip
from app.security import Principal, require_analyst, require_sensor, require_viewer
from app.services.identity import derive_actor_id, user_agent_fingerprint
from app.services.sensor_pipeline.record import record_event

router = APIRouter(tags=["honey"])
lures = APIRouter(tags=["honey-endpoints"])

SERVICES = ("ssh", "ad", "cloud", "web")
# Paths served by the extra honey endpoints below; main.py rate-limits these (plus /admin, /backup.zip, /c/*).
LURE_PATHS = {"/.env", "/.git/config", "/server-status", "/wp-login.php", "/phpinfo.php"}


class HoneyAccountCreate(BaseModel):
    username: str = Field(min_length=1, max_length=120)
    service: str = Field(default="ssh", pattern="^(ssh|ad|cloud|web)$")
    host_id: str | None = None
    note: str = Field(default="", max_length=240)


class HoneyLogin(BaseModel):
    username: str = Field(min_length=1, max_length=120)
    service: str = Field(default="ssh", pattern="^(ssh|ad|cloud|web)$")
    success: bool = False
    source_ip: str | None = Field(default=None, max_length=64)
    user_agent: str | None = Field(default=None, max_length=300)
    host_id: str | None = None
    raw: str | None = Field(default=None, max_length=400)


def _ser(a: HoneyAccount) -> dict:
    return {"id": a.id, "username": a.username, "service": a.service, "host_id": a.host_id, "note": a.note,
            "active": a.active, "trigger_count": a.trigger_count, "created_at": a.created_at.isoformat()}


@router.get("/api/honey-accounts")
def list_honey_accounts(_: Principal = Depends(require_viewer), db: Session = Depends(get_db)):
    return [_ser(a) for a in db.query(HoneyAccount).order_by(HoneyAccount.created_at.desc()).all()]


@router.post("/api/honey-accounts", status_code=201)
def create_honey_account(payload: HoneyAccountCreate, _: Principal = Depends(require_analyst),
                         db: Session = Depends(get_db)):
    if payload.host_id and db.get(Node, payload.host_id) is None:
        raise HTTPException(status_code=404, detail="host_id is not part of the network")
    row = HoneyAccount(id=f"hon-{uuid4().hex[:12]}", username=payload.username.strip(), service=payload.service,
                       host_id=payload.host_id, note=payload.note)
    db.add(row)
    db.commit()
    return _ser(row)


@router.delete("/api/honey-accounts/{account_id}")
def delete_honey_account(account_id: str, _: Principal = Depends(require_analyst), db: Session = Depends(get_db)):
    row = db.get(HoneyAccount, account_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Honey account not found")
    row.active = False
    db.commit()
    return {"id": row.id, "active": False}


def _recent_failures(db: Session, actor_id: str, now: datetime) -> int:
    cutoff, count = now - timedelta(minutes=5), 0
    for ev in db.query(Event).filter(Event.actor_id == actor_id, Event.event_type == "auth_attempt") \
            .order_by(Event.timestamp.desc()).limit(200).all():
        ts = ev.timestamp if ev.timestamp.tzinfo else ev.timestamp.replace(tzinfo=timezone.utc)
        if ts < cutoff:
            break
        if ((ev.evidence or {}).get("metadata") or {}).get("success") is False:
            count += 1
    return count


@router.post("/api/sensor/honey-account")
async def honey_account_login(payload: HoneyLogin, principal: Principal = Depends(require_sensor),
                              db: Session = Depends(get_db)):
    """Forwarded authentication log line. Only usernames registered as honey accounts raise alerts,
    so ordinary failed logins elsewhere in the organisation are ignored (matched=false)."""
    account = next((a for a in db.query(HoneyAccount).filter(HoneyAccount.active.is_(True)).all()
                    if a.username.lower() == payload.username.strip().lower() and a.service == payload.service), None)
    if account is None:
        return {"matched": False}
    host_id = principal.host_id or payload.host_id or account.host_id or settings.honey_host_id
    if db.get(Node, host_id) is None:
        raise HTTPException(status_code=404, detail="host_id is not part of the network")
    actor = derive_actor_id(ip=payload.source_ip)
    now = datetime.now(timezone.utc)
    failures = _recent_failures(db, actor, now) + (0 if payload.success else 1)
    result = await record_event(
        event_type="auth_attempt", actor_id=actor, host_id=host_id, decoy_id=None, token=None,
        action="honey_account_login" if payload.success else "honey_account_failed_login",
        credential_used=payload.success, breadcrumb_step=1, benign=False,
        metadata={"source": "honey_account", "simulated": False, "honey_account_id": account.id,
                  "service": payload.service, "success": payload.success, "source_ip": payload.source_ip,
                  "user_agent": payload.user_agent, "failed_attempts_5m": failures, "username_presented": account.username,
                  "force_alert": True, **({"force_high_alert": True} if payload.success else {})},
        simulated_timestamp=None, db=db, decoy_sensitive=True, auth_event=True)
    account.trigger_count = (account.trigger_count or 0) + 1
    db.commit()
    alert = result.get("alert") or {}
    return {"matched": True, "alert_id": alert.get("id"), "severity": alert.get("severity")}


# ------------------------------------------------------------------------------------------
# Extra honey endpoints. Inert content only; every hit is an event on the honey host.
# ------------------------------------------------------------------------------------------

_GENERIC = {
    "/.env": "APP_ENV=production\nAPP_KEY=base64:SYNTHETICxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=\nDB_HOST=db-01.internal\nDB_USER=svc_app\nDB_PASSWORD=Syn7hetic!Decoy\n",
    "/.git/config": "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://git-01.internal/northwind/portal.git\n",
    "/server-status": "Apache Server Status for northwind-web-01 (via 10.0.1.5)\nServer uptime: 41 days\n",
    "/wp-login.php": "<html><body><h1>Northwind Staff Login</h1><form method=post><input name=log><input name=pwd type=password></form></body></html>",
    "/phpinfo.php": "<html><body><h1>PHP Version 7.4.33</h1></body></html>",
}


def _make_lure(path: str):
    async def handler(request: Request, db: Session = Depends(get_db)):
        host = db.get(Node, settings.honey_host_id) or db.query(Node).first()
        if host is None:
            return Response(status_code=404)
        decoy = None
        if path == "/.env":  # serve a real deployed decoy so any credential reuse is attributable to its token
            decoy = (db.query(Decoy).filter(Decoy.status == "deployed", Decoy.decoy_type.in_(["api_artifact", "config"]))
                     .order_by(Decoy.name).first())
        ip, ua = client_ip(request), request.headers.get("user-agent", "")[:300]
        await record_event(
            event_type="endpoint_activity", actor_id=derive_actor_id(ip=ip), host_id=host.id,
            decoy_id=decoy.id if decoy else None, token=None, action=f"http_{request.method.lower()}",
            credential_used=False, breadcrumb_step=1, benign=False,
            metadata={"source": "honey_endpoint", "simulated": False, "path": path, "method": request.method,
                      "source_ip": ip, "user_agent": ua, "ua_fingerprint": user_agent_fingerprint(ua), "force_alert": True},
            simulated_timestamp=None, db=db, decoy_sensitive=True)
        body = (decoy.content or {}).get("body") if decoy else None
        media = "text/html" if path in {"/wp-login.php", "/phpinfo.php"} else "text/plain"
        return PlainTextResponse(body if isinstance(body, str) and body else _GENERIC[path], media_type=media)
    return handler


for _path in sorted(LURE_PATHS):
    lures.add_api_route(_path, _make_lure(_path), methods=["GET", "HEAD", "POST"], include_in_schema=False)
