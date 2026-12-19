"""Phase 10: auth primitives, rate limiting, client IP parsing, config guard, metrics."""
import pytest

from app.config import Settings
from app.netutil import parse_client_ip
from app.observability import Metrics
from app.ratelimit import SlidingWindowLimiter
from app.security import (create_token, decode_token, generate_api_key, hash_api_key, hash_password,
                          verify_password)


def test_password_hash_roundtrip_and_salting():
    a, b = hash_password("correct horse battery"), hash_password("correct horse battery")
    assert a != b
    assert verify_password("correct horse battery", a)
    assert not verify_password("wrong", a)
    assert not verify_password("x", "garbage")


def test_jwt_roundtrip_expiry_and_tamper():
    token = create_token("alice", "analyst", secret="s" * 32, ttl_seconds=60, now=1000)
    assert decode_token(token, secret="s" * 32, now=1010)["sub"] == "alice"
    with pytest.raises(ValueError):
        decode_token(token, secret="s" * 32, now=1061)          # expired
    with pytest.raises(ValueError):
        decode_token(token, secret="other" * 8, now=1010)       # wrong key
    head, body, sig = token.split(".")
    with pytest.raises(ValueError):
        decode_token(f"{head}.{body[:-2]}xx.{sig}", secret="s" * 32, now=1010)  # tampered payload
    with pytest.raises(ValueError):
        decode_token("not.a.jwt", secret="s" * 32)


def test_jwt_rejects_alg_none():
    import base64, json
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    forged = f"{b({'alg': 'none'})}.{b({'sub': 'x', 'role': 'admin', 'exp': 9999999999})}."
    with pytest.raises(ValueError):
        decode_token(forged, secret="s" * 32)


def test_api_key_generation_hashes_only():
    plaintext, prefix, digest = generate_api_key()
    assert plaintext.startswith("mnk_") and plaintext.startswith(prefix)
    assert digest == hash_api_key(plaintext) and plaintext not in digest


def test_neon_database_url_normalisation():
    raw = "postgresql://u:p@ep-xxx-pooler.region.aws.neon.tech/db?sslmode=require&channel_binding=require"
    s = Settings(database_url=raw, _env_file=None)
    assert s.database_url == "postgresql+psycopg://u:p@ep-xxx-pooler.region.aws.neon.tech/db?sslmode=require&channel_binding=require"


def test_sliding_window_limiter():
    clock = [0.0]
    limiter = SlidingWindowLimiter(3, 60, clock=lambda: clock[0])
    assert [limiter.allow("ip") for _ in range(4)] == [True, True, True, False]
    assert limiter.allow("other")
    clock[0] = 61
    assert limiter.allow("ip")
    assert limiter.retry_after("ip") >= 1


def test_client_ip_ignores_forwarded_header_unless_trusted():
    assert parse_client_ip("10.0.0.9", "1.2.3.4", 0) == "10.0.0.9"          # spoofing attempt ignored
    assert parse_client_ip("10.0.0.9", "6.6.6.6, 203.0.113.7", 1) == "203.0.113.7"
    assert parse_client_ip("10.0.0.9", "203.0.113.7, 10.1.1.1", 2) == "203.0.113.7"
    assert parse_client_ip("10.0.0.9", None, 1) == "10.0.0.9"
    assert parse_client_ip(None, None, 0) == "unknown"


def test_production_guard_reports_every_problem():
    bad = Settings(app_env="production", secret_key="short", cors_origins="*", admin_password="", _env_file=None)
    assert len(bad.production_problems()) == 3 and bad.auth_required
    good = Settings(app_env="production", secret_key="k" * 40, cors_origins="https://app.example.com",
                    admin_password="a-long-admin-password", _env_file=None)
    assert good.production_problems() == []
    assert Settings(app_env="development", _env_file=None).auth_required is False
    assert Settings(app_env="development", auth_enabled=True, _env_file=None).auth_required is True


def test_metrics_render_prometheus_text():
    m = Metrics()
    m.inc("x_total", {"a": "b"})
    m.inc("x_total", {"a": "b"})
    m.observe("lat_seconds", 0.02, {"route": "/r"})
    text = m.render()
    assert 'x_total{a="b"} 2' in text
    assert 'lat_seconds_bucket{route="/r",le="0.025"} 1' in text
    assert 'lat_seconds_count{route="/r"} 1' in text


def test_production_guard_rejects_placeholder_secrets():
    placeholder = Settings(app_env="production", secret_key="change-me-" + "x" * 40, cors_origins="https://a.example",
                           admin_password="change-me-now", _env_file=None)
    assert len(placeholder.production_problems()) == 2
