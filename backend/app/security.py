"""Authentication and authorisation (Phase 10).

* Dashboard users sign in with username/password and receive a short-lived HS256 JWT.
* Sensors and agents authenticate with host-scoped API keys (``X-API-Key``).
* Roles: viewer < analyst < admin.

Only the Python standard library is used for JWT/password hashing so the module is small and
easy to audit. When ``settings.auth_required`` is false (development/tests) every request is
treated as an admin so the simulator keeps working without credentials.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import Depends, HTTPException
from sqlalchemy.orm import Session
from starlette.requests import HTTPConnection

from app.config import settings
from app.database import get_db

ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}
PBKDF2_ITERATIONS = 210_000
API_KEY_PREFIX = "mnk_"


# --------------------------------------------------------------------------------------------
# Password hashing
# --------------------------------------------------------------------------------------------

def hash_password(password: str, *, iterations: int = PBKDF2_ITERATIONS, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations, salt_hex, digest_hex = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations))
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


# --------------------------------------------------------------------------------------------
# JWT (HS256)
# --------------------------------------------------------------------------------------------

def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def create_token(subject: str, role: str, *, secret: str | None = None, ttl_seconds: int | None = None,
                 now: float | None = None) -> str:
    secret = secret or settings.secret_key
    issued = int(now if now is not None else time.time())
    ttl = ttl_seconds if ttl_seconds is not None else settings.token_ttl_minutes * 60
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = _b64(json.dumps({"sub": subject, "role": role, "iat": issued, "exp": issued + ttl},
                           separators=(",", ":")).encode())
    signature = hmac.new(secret.encode(), f"{header}.{body}".encode(), hashlib.sha256).digest()
    return f"{header}.{body}.{_b64(signature)}"


def decode_token(token: str, *, secret: str | None = None, now: float | None = None) -> dict:
    """Return the claims or raise ValueError for any malformed, forged or expired token."""
    secret = secret or settings.secret_key
    try:
        header_b64, body_b64, sig_b64 = token.split(".")
        header = json.loads(_unb64(header_b64))
        if header.get("alg") != "HS256":
            raise ValueError("unsupported algorithm")
        expected = hmac.new(secret.encode(), f"{header_b64}.{body_b64}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _unb64(sig_b64)):
            raise ValueError("bad signature")
        claims = json.loads(_unb64(body_b64))
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid token") from exc
    if int(claims.get("exp", 0)) < int(now if now is not None else time.time()):
        raise ValueError("token expired")
    if claims.get("role") not in ROLE_RANK:
        raise ValueError("invalid role")
    return claims


# --------------------------------------------------------------------------------------------
# API keys for sensors / agents
# --------------------------------------------------------------------------------------------

def generate_api_key() -> tuple[str, str, str]:
    """Return (plaintext, prefix, sha256-hex). The plaintext is shown to the operator exactly once."""
    plaintext = API_KEY_PREFIX + secrets.token_urlsafe(32)
    return plaintext, plaintext[:12], hash_api_key(plaintext)


def hash_api_key(plaintext: str) -> str:
    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------------------------
# Principals and FastAPI dependencies
# --------------------------------------------------------------------------------------------

@dataclass
class Principal:
    kind: str            # "user" | "apikey" | "anonymous"
    name: str
    role: str            # viewer | analyst | admin | sensor
    host_id: str | None = None
    api_key_id: str | None = None

    @property
    def rank(self) -> int:
        return ROLE_RANK.get(self.role, 0)


def _bearer_token(request: HTTPConnection) -> str | None:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip() or None
    # GET-only query token so browsers can open report downloads and WebSockets.
    if request.scope.get("method", "GET") == "GET":  # WebSocket handshakes carry no method
        return request.query_params.get("access_token") or None
    return None


def resolve_principal(request: HTTPConnection, db: Session) -> Principal | None:
    """Return the authenticated principal, or None when no valid credential was presented."""
    from app.models import ApiKey  # local import: models import database, avoid cycles at import time

    api_key = request.headers.get("x-api-key")
    if api_key:
        row = db.query(ApiKey).filter(ApiKey.key_hash == hash_api_key(api_key), ApiKey.revoked.is_(False)).first()
        if row is None:
            return None
        row.last_used_at = datetime.now(timezone.utc)
        db.commit()
        return Principal("apikey", row.name, "sensor", host_id=row.host_id, api_key_id=row.id)

    token = _bearer_token(request)
    if token:
        try:
            claims = decode_token(token)
        except ValueError:
            return None
        return Principal("user", str(claims["sub"]), str(claims["role"]))
    return None


def get_principal(request: HTTPConnection, db: Session = Depends(get_db)) -> Principal:
    principal = resolve_principal(request, db)
    if not settings.auth_required:
        return principal or Principal("anonymous", "auth-disabled", "admin")
    if principal is None:
        raise HTTPException(status_code=401, detail="Authentication required",
                            headers={"WWW-Authenticate": "Bearer"})
    return principal


def require_role(minimum: str):
    """Dependency factory: dashboard users only (API keys are not accepted)."""
    needed = ROLE_RANK[minimum]

    def dependency(principal: Principal = Depends(get_principal)) -> Principal:
        if principal.rank < needed:
            raise HTTPException(status_code=403, detail=f"{minimum} role required")
        return principal

    return dependency


require_viewer = require_role("viewer")
require_analyst = require_role("analyst")
require_admin = require_role("admin")


def require_by_method(request: HTTPConnection, principal: Principal = Depends(get_principal)) -> Principal:
    """Router-level default: reads need viewer, writes need analyst. API keys are not dashboard users."""
    method = request.scope.get("method", "GET")
    needed = ROLE_RANK["viewer"] if method in {"GET", "HEAD", "OPTIONS"} else ROLE_RANK["analyst"]
    if principal.rank < needed:
        raise HTTPException(status_code=403, detail="Insufficient role")
    return principal


def require_sensor(principal: Principal = Depends(get_principal)) -> Principal:
    """Sensor ingestion: a valid API key, or an analyst+ dashboard user (Play mode, scenarios)."""
    if principal.kind == "apikey" or principal.rank >= ROLE_RANK["analyst"]:
        return principal
    raise HTTPException(status_code=403, detail="Sensor API key or analyst role required")
