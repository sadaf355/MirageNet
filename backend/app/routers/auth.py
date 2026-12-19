"""Login, current-user and credential management (Phase 10)."""
from __future__ import annotations

import re
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import ApiKey, Node, User
from app.security import (ROLE_RANK, Principal, create_token, generate_api_key, get_principal,
                          hash_password, require_admin, verify_password)

router = APIRouter(prefix="/api/auth", tags=["auth"])
_USERNAME = re.compile(r"^[A-Za-z0-9._@-]{3,80}$")
_DUMMY_HASH = hash_password("not-a-real-password", iterations=1000)  # equalises timing for unknown users


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=256)


class UserCreate(BaseModel):
    username: str
    password: str = Field(min_length=10, max_length=256)
    role: str = "analyst"


class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    host_id: str | None = None


def ensure_admin(db: Session) -> None:
    """Create the first admin (and the optional public demo analyst) when auth is on."""
    if not settings.auth_required:
        return
    if db.query(User).count() == 0 and settings.admin_password:
        db.add(User(id=f"usr-{uuid4().hex[:12]}", username=settings.admin_username,
                    password_hash=hash_password(settings.admin_password), role="admin"))
    if settings.demo_password and not db.query(User).filter(User.username == settings.demo_username).first():
        db.add(User(id=f"usr-{uuid4().hex[:12]}", username=settings.demo_username,
                    password_hash=hash_password(settings.demo_password), role="analyst"))
    db.commit()


@router.get("/config")
def auth_config():
    config = {"auth_required": settings.auth_required, "roles": list(ROLE_RANK)}
    if settings.auth_required and settings.demo_password:   # deliberately public: a low-privilege analyst for visitors
        config["demo"] = {"username": settings.demo_username, "password": settings.demo_password, "role": "analyst"}
    return config


@router.post("/login")
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == payload.username).first()
    ok = verify_password(payload.password, user.password_hash if user else _DUMMY_HASH)
    if not user or user.disabled or not ok:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    return {"access_token": create_token(user.username, user.role), "token_type": "bearer",
            "expires_in": settings.token_ttl_minutes * 60, "role": user.role, "username": user.username}


@router.get("/me")
def me(principal: Principal = Depends(get_principal)):
    return {"username": principal.name, "role": principal.role, "kind": principal.kind,
            "auth_required": settings.auth_required}


@router.get("/users")
def list_users(_: Principal = Depends(require_admin), db: Session = Depends(get_db)):
    return [{"id": u.id, "username": u.username, "role": u.role, "disabled": u.disabled,
             "created_at": u.created_at.isoformat()} for u in db.query(User).order_by(User.username).all()]


@router.post("/users", status_code=201)
def create_user(payload: UserCreate, _: Principal = Depends(require_admin), db: Session = Depends(get_db)):
    if not _USERNAME.match(payload.username):
        raise HTTPException(status_code=422, detail="username must be 3-80 chars: letters, digits, . _ @ -")
    if payload.role not in ROLE_RANK:
        raise HTTPException(status_code=422, detail=f"role must be one of {', '.join(ROLE_RANK)}")
    if db.query(User).filter(User.username == payload.username).first():
        raise HTTPException(status_code=409, detail="username already exists")
    user = User(id=f"usr-{uuid4().hex[:12]}", username=payload.username,
                password_hash=hash_password(payload.password), role=payload.role)
    db.add(user)
    db.commit()
    return {"id": user.id, "username": user.username, "role": user.role}


@router.get("/api-keys")
def list_api_keys(_: Principal = Depends(require_admin), db: Session = Depends(get_db)):
    return [{"id": k.id, "name": k.name, "prefix": k.key_prefix, "host_id": k.host_id, "revoked": k.revoked,
             "created_at": k.created_at.isoformat(),
             "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None,
             "meta": k.meta or {}} for k in db.query(ApiKey).order_by(ApiKey.created_at.desc()).all()]


@router.post("/api-keys", status_code=201)
def create_api_key(payload: ApiKeyCreate, _: Principal = Depends(require_admin), db: Session = Depends(get_db)):
    if payload.host_id and db.get(Node, payload.host_id) is None:
        raise HTTPException(status_code=404, detail="host_id is not part of the network")
    plaintext, prefix, digest = generate_api_key()
    row = ApiKey(id=f"key-{uuid4().hex[:12]}", name=payload.name, key_prefix=prefix, key_hash=digest,
                 host_id=payload.host_id)
    db.add(row)
    db.commit()
    return {"id": row.id, "name": row.name, "host_id": row.host_id, "prefix": prefix,
            "api_key": plaintext, "note": "Store this key now; it cannot be shown again."}


@router.delete("/api-keys/{key_id}")
def revoke_api_key(key_id: str, _: Principal = Depends(require_admin), db: Session = Depends(get_db)):
    row = db.get(ApiKey, key_id)
    if row is None:
        raise HTTPException(status_code=404, detail="API key not found")
    row.revoked = True
    db.commit()
    return {"id": row.id, "revoked": True}
