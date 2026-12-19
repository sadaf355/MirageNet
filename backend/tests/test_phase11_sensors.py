"""Phase 10-12 API behaviour: canaries, agent, honey accounts, allow-list, feedback, auth enforcement.

These tests use the FastAPI TestClient (SQLite). Auth is relaxed in development, so most tests run
without credentials; the auth tests switch enforcement on with monkeypatch.
"""
import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.database import SessionLocal
from app.main import app
from app.models import AllowlistEntry, Decoy, User
from app.security import hash_password

client = TestClient(app)
GIF = b"GIF89a"


@pytest.fixture(autouse=True)
def clean_tuning_state():
    """Allow-list entries and scoring overrides persist in the shared dev database; start each test clean."""
    from app.models import AppSetting
    def wipe():
        with SessionLocal() as db:
            db.query(AllowlistEntry).delete()
            db.query(AppSetting).delete()
            db.commit()
    wipe()
    yield
    wipe()


def _alerts():
    return client.get("/api/alerts?limit=100").json()


def _alert_for(**evidence_match):
    for alert in _alerts():
        meta = (alert["evidence"] or {}).get("metadata") or {}
        if all(meta.get(k) == v for k, v in evidence_match.items()):
            return alert
    return None


def test_canary_hit_creates_high_alert_then_dedups():
    created = client.post("/api/canary", json={"label": "Finance share doc", "kind": "doc"}).json()
    assert created["embed"].startswith("<img") and created["url"].endswith("/c/" + created["token"])
    headers = {"user-agent": "curl/8.5"}
    first = client.get(f"/c/{created['token']}", headers=headers)
    assert first.status_code == 200 and first.content.startswith(GIF)
    alert = _alert_for(canary_id=created["id"])
    assert alert and alert["severity"] == "high" and alert["evidence"]["simulated"] is False
    client.get(f"/c/{created['token']}", headers=headers)
    again = _alert_for(canary_id=created["id"])
    assert again["id"] == alert["id"] and again["evidence"]["repeat_count"] >= 2
    listed = {c["id"]: c for c in client.get("/api/canary").json()}
    assert listed[created["id"]]["trigger_count"] == 2


def test_unknown_canary_token_is_indistinguishable_and_silent():
    before = len(_alerts())
    resp = client.get("/c/doesnotexist0000")
    assert resp.status_code == 200 and resp.content.startswith(GIF)
    assert len(_alerts()) == before


def test_link_preview_bot_is_downscored_by_builtin_allowlist():
    token = client.post("/api/canary", json={"label": "Shared in Slack", "kind": "url"}).json()
    client.get(f"/c/{token['token']}", headers={"user-agent": "Slackbot-LinkExpanding 1.0"})
    alert = _alert_for(canary_id=token["id"])
    assert alert["severity"] != "high"
    assert alert["evidence"]["allowlist_match"]["builtin"] is True


def test_allowlist_crud_and_validation():
    assert client.post("/api/allowlist", json={"kind": "ip", "value": "not-an-ip"}).status_code == 422
    row = client.post("/api/allowlist", json={"kind": "cidr", "value": "192.0.2.0/24", "note": "scanner VLAN"}).json()
    listing = client.get("/api/allowlist").json()
    assert any(e["id"] == row["id"] for e in listing["entries"]) and listing["builtin"]
    assert client.delete(f"/api/allowlist/{row['id']}").json()["active"] is False
    assert not any(e["id"] == row["id"] for e in client.get("/api/allowlist").json()["entries"])


def test_scoring_config_roundtrip_and_rejection():
    assert client.put("/api/settings/scoring", json={"w_decoy": 0.9}).status_code == 422
    ok = client.put("/api/settings/scoring", json={"w_decoy": 0.4, "w_novelty": 0.2, "w_credential": 0.2, "w_progress": 0.2})
    assert ok.status_code == 200 and ok.json()["config"]["w_decoy"] == 0.4
    reset = client.post("/api/settings/scoring/reset").json()["config"]
    assert reset["w_decoy"] == 0.35


def test_feedback_updates_status_and_can_allowlist_the_source():
    token = client.post("/api/canary", json={"label": "Feedback target", "kind": "url"}).json()
    client.get(f"/c/{token['token']}", headers={"user-agent": "Mozilla/5.0 scanner", "x-forwarded-for": "198.51.100.77"})
    alert = _alert_for(canary_id=token["id"])
    assert client.post(f"/api/alerts/{alert['id']}/feedback", json={"verdict": "maybe"}).status_code == 422
    bad = client.post(f"/api/alerts/{alert['id']}/feedback", json={"verdict": "true_positive", "allowlist_kind": "ip"})
    assert bad.status_code == 422                                  # cannot allow-list a confirmed threat
    ok = client.post(f"/api/alerts/{alert['id']}/feedback",
                     json={"verdict": "benign_expected", "note": "pen-test", "allowlist_kind": "actor"})
    assert ok.status_code == 200 and ok.json()["status"] == "benign_expected"
    assert ok.json()["allowlist_entry"]["kind"] == "actor"
    assert client.get(f"/api/alerts/{alert['id']}/feedback").json()["verdict"] == "benign_expected"
    assert client.get("/api/settings/scoring/suggestion").json()["ready"] is False


def test_honey_account_only_alerts_for_registered_names():
    assert client.post("/api/sensor/honey-account", json={"username": "randomuser", "service": "ssh"}).json() == {"matched": False}
    client.post("/api/honey-accounts", json={"username": "svc_backup_admin", "service": "ssh"})
    hit = client.post("/api/sensor/honey-account", json={"username": "SVC_BACKUP_ADMIN", "service": "ssh",
                                                         "success": True, "source_ip": "203.0.113.50"}).json()
    assert hit["matched"] is True and hit["severity"] == "high"
    miss = client.post("/api/sensor/honey-account", json={"username": "svc_backup_admin", "service": "ad"}).json()
    assert miss == {"matched": False}                              # service must match too


def test_extra_honey_endpoint_records_event_and_serves_inert_content():
    resp = client.get("/.git/config", headers={"user-agent": "zgrab/0.x"})
    assert resp.status_code == 200 and "northwind" in resp.text.lower()
    alert = _alert_for(path="/.git/config")
    assert alert and alert["evidence"]["source"] == "honey_endpoint"


def test_agent_manifest_and_file_events_with_enforced_auth(monkeypatch):
    db = SessionLocal()
    decoy = db.query(Decoy).filter(Decoy.status == "deployed").first()
    host_id, decoy_id = decoy.host_id, decoy.id
    if not db.query(User).filter(User.username == "tester-admin").first():
        db.add(User(id="usr-test-admin", username="tester-admin", password_hash=hash_password("a-long-test-password"), role="admin"))
        db.add(User(id="usr-test-viewer", username="tester-viewer", password_hash=hash_password("a-long-test-password"), role="viewer"))
        db.commit()
    db.close()

    monkeypatch.setattr(settings, "auth_enabled", True)
    assert client.get("/api/alerts").status_code == 401
    assert client.get("/api/auth/config").json()["auth_required"] is True
    assert client.post("/api/auth/login", json={"username": "tester-admin", "password": "wrong-password"}).status_code == 401

    def login(name):
        body = client.post("/api/auth/login", json={"username": name, "password": "a-long-test-password"}).json()
        return {"Authorization": f"Bearer {body['access_token']}"}

    admin, viewer = login("tester-admin"), login("tester-viewer")
    assert client.get("/api/alerts", headers=viewer).status_code == 200
    assert client.post("/api/allowlist", headers=viewer, json={"kind": "ip", "value": "192.0.2.1"}).status_code == 403
    assert client.post("/api/reset", headers=viewer).status_code == 403
    assert client.post("/api/auth/api-keys", headers=viewer, json={"name": "x"}).status_code == 403

    key = client.post("/api/auth/api-keys", headers=admin, json={"name": "agent-test", "host_id": host_id}).json()
    agent = {"X-API-Key": key["api_key"]}
    assert client.get("/api/alerts", headers=agent).status_code == 403           # sensor keys are not dashboard users
    manifest = client.get("/api/agent/manifest", headers=agent).json()
    assert manifest["host_id"] == host_id and any(f["id"] == decoy_id for f in manifest["files"])
    batch = {"events": [{"decoy_id": decoy_id, "action": "open", "user": "mallory", "process": "cat"}]}
    result = client.post("/api/agent/events", headers=agent, json=batch).json()
    assert result["accepted"] == 1 and result["results"][0]["alert_id"]
    foreign = client.post("/api/agent/events", headers=agent,
                          json={"events": [{"decoy_id": "nope", "action": "open"}]}).json()
    assert foreign["accepted"] == 0
    assert client.get("/api/agent/manifest").status_code == 401
    other_host = "fs-01" if host_id != "fs-01" else "ws-01"
    assert client.get(f"/api/agent/manifest?host_id={other_host}", headers=agent).status_code == 403
    client.delete(f"/api/auth/api-keys/{key['id']}", headers=admin)
    assert client.get("/api/agent/manifest", headers=agent).status_code == 401   # revoked
    assert client.get("/metrics").status_code == 403
    assert client.get("/metrics", headers=admin).status_code == 200


def test_rate_limit_on_login(monkeypatch):
    from app.main import limiters
    limiters["login"].max_events = 3
    try:
        codes = [client.post("/api/auth/login", json={"username": "x", "password": "y"}).status_code for _ in range(5)]
        assert codes[-1] == 429 and "Retry-After" in client.post("/api/auth/login", json={"username": "x", "password": "y"}).headers
    finally:
        limiters["login"].max_events = settings.login_rate_per_minute
