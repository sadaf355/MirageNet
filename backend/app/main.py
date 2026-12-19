import logging
from contextlib import asynccontextmanager
from time import perf_counter

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse

from app.config import settings
from app.database import Base, SessionLocal, engine
from app.netutil import client_ip
from app.observability import metrics, new_request_id, setup_logging
from app.ratelimit import SlidingWindowLimiter
from app.routers import (adaption, agent, alerts, auth, canary, decoys, evaluation, honey, incidents, network,
                         play, scenarios, sensors, system, tuning)
from app.security import ROLE_RANK, decode_token, require_by_method
from app.seed import seed_nodes

log = logging.getLogger("miragenet")


@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_logging(settings.log_level, settings.log_json)
    problems = settings.production_problems()
    if problems:
        raise RuntimeError("Refusing to start in production: " + "; ".join(problems))
    if settings.auto_create_tables:
        Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_nodes(db)
        auth.ensure_admin(db)
        from app.models import Decoy
        if db.query(Decoy).count() == 0:
            from app.services.forge import forge_decoys
            forge_decoys(db, 60, company_profile="Northwind Logistics demo")
            staged = db.query(Decoy).filter(Decoy.status == "staged").all()
            for decoy in staged:
                decoy.status = "deployed"
            db.commit()
    from app.services.stream import alert_stream
    await alert_stream.start(settings.redis_url)
    log.info("MirageNet API started (env=%s, auth_required=%s)", settings.app_env, settings.auth_required)
    yield
    await alert_stream.stop()


app = FastAPI(title=settings.app_name, version="0.2.0",
              description="Cyber deception platform: sandboxed simulator plus real decoy sensors (canaries, host agent, honey accounts).",
              lifespan=lifespan)

_protected = [Depends(require_by_method)]
app.include_router(system.router)
app.include_router(auth.router)
app.include_router(network.router, dependencies=_protected)
app.include_router(alerts.router, dependencies=_protected)
app.include_router(sensors.router)  # per-route: sensor ingestion needs a key, honey lures stay public
app.include_router(decoys.router, dependencies=_protected)
app.include_router(incidents.router, dependencies=_protected)
app.include_router(scenarios.router, dependencies=_protected)
app.include_router(evaluation.router, dependencies=_protected)
app.include_router(play.router, dependencies=_protected)
app.include_router(adaption.router, dependencies=_protected)
app.include_router(canary.public_router)
app.include_router(canary.api_router)
app.include_router(agent.router)
app.include_router(honey.router)
app.include_router(honey.lures)
app.include_router(tuning.router)


@app.get("/")
def root():
    return {"name": "MirageNet", "api_docs": "/docs", "status": "ready",
            "safety_mode": "synthetic-sandbox-only"}


@app.get("/metrics", include_in_schema=False)
def prometheus_metrics(request: Request):
    if settings.auth_required:
        presented = request.headers.get("authorization", "")[7:].strip()
        allowed = bool(settings.metrics_token) and presented == settings.metrics_token
        if not allowed:
            try:
                allowed = ROLE_RANK.get(decode_token(presented).get("role"), 0) >= ROLE_RANK["admin"]
            except ValueError:
                allowed = False
        if not allowed:
            return JSONResponse({"detail": "Forbidden"}, status_code=403)
    return PlainTextResponse(metrics.render(), media_type="text/plain; version=0.0.4")


# ---------------------------------------------------------------------------------------------
# Edge guard: request id, body limit, rate limits, security headers, metrics, sensor latency.
# ---------------------------------------------------------------------------------------------
limiters = {
    "login": SlidingWindowLimiter(settings.login_rate_per_minute),
    "public": SlidingWindowLimiter(settings.public_rate_per_minute),
    "sensor": SlidingWindowLimiter(settings.sensor_rate_per_minute),
}
_PUBLIC_PATHS = honey.LURE_PATHS | {"/admin", "/backup.zip"}


def _limit_bucket(path: str):
    if path == "/api/auth/login":
        return "login"
    if path in _PUBLIC_PATHS or path.startswith("/c/"):
        return "public"
    if path.startswith("/api/sensor/") or path.startswith("/api/agent/") or path == "/api/canary/dns-event":
        return "sensor"
    return None


@app.middleware("http")
async def edge_guard(request: Request, call_next):
    started = perf_counter()
    request_id = request.headers.get("x-request-id") or new_request_id()
    path = request.url.path

    limit = 10_000_000 if path.startswith("/api/adaption/") else settings.max_body_bytes
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        return JSONResponse({"detail": "Request body too large"}, status_code=413, headers={"X-Request-ID": request_id})

    bucket = _limit_bucket(path) if settings.rate_limit_enabled and request.method != "OPTIONS" else None
    if bucket:
        key = client_ip(request) + (":" + request.headers.get("x-api-key", "")[:12] if bucket == "sensor" else "")
        if not limiters[bucket].allow(key):
            metrics.inc("miragenet_rate_limited_total", {"bucket": bucket})
            return JSONResponse({"detail": "Too many requests"}, status_code=429,
                                headers={"Retry-After": str(limiters[bucket].retry_after(key)), "X-Request-ID": request_id})

    response = await call_next(request)
    elapsed = perf_counter() - started
    route = request.scope.get("route")
    route_path = getattr(route, "path", "unmatched")

    response.headers["X-Request-ID"] = request_id
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    if request.headers.get("x-forwarded-proto") == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if path.startswith("/api/sensor/"):
        response.headers["X-Sensor-Latency-Seconds"] = f"{elapsed:.6f}"

    metrics.inc("miragenet_http_requests_total",
                {"method": request.method, "route": route_path, "status": str(response.status_code)})
    metrics.observe("miragenet_http_request_seconds", elapsed, {"route": route_path})
    if path != "/metrics":
        log.info("%s %s -> %s", request.method, path, response.status_code,
                 extra={"request_id": request_id, "method": request.method, "path": path,
                        "status": response.status_code, "duration_ms": round(elapsed * 1000, 2)})
    return response

# Added last so CORS is the outermost layer and 413/429 responses still carry CORS headers.
app.add_middleware(CORSMiddleware, allow_origins=settings.allowed_origins, allow_credentials=False,
                   allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
                   allow_headers=["Authorization", "Content-Type", "X-API-Key"],
                   expose_headers=["X-Sensor-Latency-Seconds", "X-Request-ID"])
