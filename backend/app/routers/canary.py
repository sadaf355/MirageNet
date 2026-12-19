"""Canary tokens (Phase 11): secret URLs / DNS names / document pixels that alert when anyone touches them."""
from __future__ import annotations

import secrets
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import CanaryToken, Decoy, Node
from app.netutil import client_ip
from app.security import Principal, require_analyst, require_sensor, require_viewer
from app.services.identity import derive_actor_id, user_agent_fingerprint
from app.services.sensor_pipeline.record import record_event

public_router = APIRouter(tags=["canary"])
api_router = APIRouter(prefix="/api/canary", tags=["canary"])

# 1x1 transparent GIF
_GIF = bytes.fromhex("47494638396101000100800000000000ffffff21f90401000000002c00000000010001000002024401003b")
_NO_STORE = {"Cache-Control": "no-store, max-age=0", "X-Robots-Tag": "noindex"}


class CanaryCreate(BaseModel):
    label: str = Field(min_length=1, max_length=160)
    kind: str = Field(default="url", pattern="^(url|dns|doc)$")
    host_id: str | None = None
    decoy_id: str | None = None


def _serialize(row: CanaryToken) -> dict:
    url = f"{settings.public_base_url.rstrip('/')}/c/{row.token}"
    dns_name = f"{row.token}.{settings.canary_dns_domain}" if settings.canary_dns_domain else None
    snippet = {"url": url, "dns": dns_name, "doc": f'<img src="{url}" width="1" height="1" alt="">'}[row.kind]
    return {"id": row.id, "token": row.token, "kind": row.kind, "label": row.label, "host_id": row.host_id,
            "decoy_id": row.decoy_id, "active": row.active, "trigger_count": row.trigger_count,
            "created_at": row.created_at.isoformat(),
            "last_triggered_at": row.last_triggered_at.isoformat() if row.last_triggered_at else None,
            "url": url, "dns_name": dns_name, "embed": snippet}


async def fire_canary(db: Session, row: CanaryToken, *, ip: str, user_agent: str, extra: dict | None = None) -> dict:
    host_id = row.host_id if row.host_id and db.get(Node, row.host_id) else settings.honey_host_id
    if db.get(Node, host_id) is None:
        first = db.query(Node).first()
        if first is None:
            raise HTTPException(status_code=503, detail="No hosts seeded")
        host_id = first.id
    decoy = db.get(Decoy, row.decoy_id) if row.decoy_id else None
    result = await record_event(
        event_type="canary_trigger", actor_id=derive_actor_id(ip=ip), host_id=host_id,
        decoy_id=decoy.id if decoy else None, token=None, action=f"canary_{row.kind}_hit",
        credential_used=False, breadcrumb_step=1, benign=False,
        metadata={"source": "canary", "simulated": False, "canary_id": row.id, "canary_kind": row.kind,
                  "canary_label": row.label, "source_ip": ip, "user_agent": user_agent,
                  "ua_fingerprint": user_agent_fingerprint(user_agent),
                  "force_alert": True, "force_high_alert": True, **(extra or {})},
        simulated_timestamp=None, db=db, decoy_sensitive=True, auth_event=False)
    row.trigger_count = (row.trigger_count or 0) + 1
    row.last_triggered_at = datetime.now(timezone.utc)
    db.commit()
    return result


async def _public_hit(token: str, request: Request, db: Session) -> Response:
    row = db.query(CanaryToken).filter(CanaryToken.token == token, CanaryToken.active.is_(True)).first()
    if row is not None:  # unknown tokens get the identical response so the endpoint is not an oracle
        await fire_canary(db, row, ip=client_ip(request), user_agent=request.headers.get("user-agent", "")[:300],
                          extra={"referer": request.headers.get("referer", "")[:300]})
    return Response(content=_GIF, media_type="image/gif", headers=_NO_STORE)


@public_router.api_route("/c/{token}", methods=["GET", "HEAD"], include_in_schema=False)
async def canary_hit(token: str, request: Request, db: Session = Depends(get_db)):
    return await _public_hit(token, request, db)


@public_router.api_route("/c/{token}/{rest:path}", methods=["GET", "HEAD"], include_in_schema=False)
async def canary_hit_path(token: str, rest: str, request: Request, db: Session = Depends(get_db)):
    return await _public_hit(token, request, db)


class DnsQuery(BaseModel):
    qname: str = Field(min_length=3, max_length=253)
    source_ip: str = Field(min_length=3, max_length=64)
    qtype: str = Field(default="A", max_length=10)


@api_router.post("/dns-event")
async def dns_event(payload: DnsQuery, _: Principal = Depends(require_sensor), db: Session = Depends(get_db)):
    """Ingest a DNS query forwarded by your authoritative canary DNS server."""
    domain = settings.canary_dns_domain.strip(".").lower()
    if not domain:
        raise HTTPException(status_code=400, detail="CANARY_DNS_DOMAIN is not configured")
    qname = payload.qname.strip(".").lower()
    if not qname.endswith("." + domain):
        return {"matched": False}
    token = qname[: -(len(domain) + 1)].split(".")[-1]
    row = db.query(CanaryToken).filter(CanaryToken.token == token, CanaryToken.kind == "dns",
                                       CanaryToken.active.is_(True)).first()
    if row is None:
        return {"matched": False}
    result = await fire_canary(db, row, ip=payload.source_ip, user_agent="",
                               extra={"qname": qname, "qtype": payload.qtype})
    return {"matched": True, "alert": (result.get("alert") or {}).get("id")}


@api_router.get("")
def list_canaries(_: Principal = Depends(require_viewer), db: Session = Depends(get_db)):
    return [_serialize(r) for r in db.query(CanaryToken).order_by(CanaryToken.created_at.desc()).all()]


@api_router.post("", status_code=201)
def create_canary(payload: CanaryCreate, _: Principal = Depends(require_analyst), db: Session = Depends(get_db)):
    if payload.host_id and db.get(Node, payload.host_id) is None:
        raise HTTPException(status_code=404, detail="host_id is not part of the network")
    if payload.decoy_id and db.get(Decoy, payload.decoy_id) is None:
        raise HTTPException(status_code=404, detail="decoy_id not found")
    if payload.kind == "dns" and not settings.canary_dns_domain:
        raise HTTPException(status_code=400, detail="CANARY_DNS_DOMAIN must be configured for DNS canaries")
    row = CanaryToken(id=f"can-{uuid4().hex[:12]}", token=secrets.token_hex(10), kind=payload.kind,
                      label=payload.label, host_id=payload.host_id, decoy_id=payload.decoy_id)
    db.add(row)
    db.commit()
    return _serialize(row)


@api_router.delete("/{canary_id}")
def deactivate_canary(canary_id: str, _: Principal = Depends(require_analyst), db: Session = Depends(get_db)):
    row = db.get(CanaryToken, canary_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Canary not found")
    row.active = False  # keep the row so past alerts still resolve
    db.commit()
    return {"id": row.id, "active": False}
