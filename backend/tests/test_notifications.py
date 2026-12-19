"""Tests for outbound HMAC-SHA256 webhook and Slack alert delivery."""
import hashlib
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from app.services.notifications import dispatch_alert_sync, get_delivery_log, sign_payload


def test_webhook_hmac_and_slack_delivery():
    received: list[tuple[str, dict[str, str], bytes]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            received.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
            self.send_response(200)
            self.end_headers()

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        secret = "test-webhook-secret"
        cfg = {
            "enabled": True,
            "webhook_url": f"http://127.0.0.1:{port}/hook",
            "webhook_secret": secret,
            "slack_webhook_url": f"http://127.0.0.1:{port}/slack",
        }
        payload = {"id": "alt-1", "severity": "high", "title": "Canary hit", "host_id": "web-01", "actor": "10.0.0.5"}
        results = dispatch_alert_sync(cfg, payload)
        assert len(results) == 2
        assert all(r["ok"] and r["status"] == 200 for r in results)

        hook_req = next(r for r in received if r[0] == "/hook")
        expected_sig = "sha256=" + hmac.new(secret.encode(), hook_req[2], hashlib.sha256).hexdigest()
        assert hook_req[1]["x-miragenet-signature"] == expected_sig
        assert sign_payload(secret, hook_req[2]) == expected_sig

        slack_req = next(r for r in received if r[0] == "/slack")
        slack_json = json.loads(slack_req[2].decode("utf-8"))
        assert "Canary hit" in slack_json["text"]

        log = get_delivery_log()
        assert len(log) >= 2
    finally:
        server.shutdown()
        server.server_close()


def _start_sink():
    received: list[tuple[str, dict[str, str], bytes]] = []
    event = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            received.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
            self.send_response(200)
            self.end_headers()
            event.set()

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, received, event


def test_notification_settings_api_never_returns_secret_and_tests_delivery(client):
    from app.config import settings
    from app.security import create_token
    from app.services.notifications import clear_delivery_log

    clear_delivery_log()
    server, port, received, _ = _start_sink()
    orig_auth = settings.auth_enabled
    try:
        # Admin-only enforcement when auth is enabled
        settings.auth_enabled = True
        analyst_tok = create_token("analyst-1", "analyst")
        admin_tok = create_token("admin-1", "admin")

        r = client.get("/api/settings/notifications", headers={"Authorization": f"Bearer {analyst_tok}"})
        assert r.status_code == 403
        r = client.put("/api/settings/notifications", json={"enabled": True}, headers={"Authorization": f"Bearer {analyst_tok}"})
        assert r.status_code == 403
        r = client.post("/api/settings/notifications/test", headers={"Authorization": f"Bearer {analyst_tok}"})
        assert r.status_code == 403

        # Save settings with secret as admin
        r = client.put(
            "/api/settings/notifications",
            json={
                "enabled": True,
                "webhook_url": f"http://127.0.0.1:{port}/hook",
                "webhook_secret": "super-secret-hmac",
                "slack_webhook_url": f"http://127.0.0.1:{port}/slack",
            },
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert r.status_code == 200
        cfg = r.json()["config"]
        assert cfg["enabled"] is True
        assert cfg["has_webhook_secret"] is True
        assert "webhook_secret" not in cfg
        assert "super-secret-hmac" not in r.text

        # Updating without webhook_secret preserves the stored secret
        r = client.put(
            "/api/settings/notifications",
            json={"enabled": True, "webhook_url": f"http://127.0.0.1:{port}/hook"},
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert r.status_code == 200
        assert r.json()["config"]["has_webhook_secret"] is True

        # Send test notification
        r = client.post("/api/settings/notifications/test", headers={"Authorization": f"Bearer {admin_tok}"})
        assert r.status_code == 200
        data = r.json()
        assert len(data["results"]) == 2
        assert all(item["ok"] for item in data["results"])
        assert len(data["deliveries"]) >= 2

        hook_req = next(item for item in received if item[0] == "/hook")
        expected_sig = sign_payload("super-secret-hmac", hook_req[2])
        assert hook_req[1]["x-miragenet-signature"] == expected_sig
    finally:
        settings.auth_enabled = orig_auth
        # Reset notification config so other tests do not hit closed server
        client.put("/api/settings/notifications", json={"enabled": False, "webhook_url": "", "slack_webhook_url": "", "clear_secret": True})
        server.shutdown()
        server.server_close()


def test_record_event_dispatches_high_severity_non_benign_only(client):
    from app.database import SessionLocal
    from app.models import Decoy

    server, port, received, event = _start_sink()
    try:
        r = client.put(
            "/api/settings/notifications",
            json={
                "enabled": True,
                "webhook_url": f"http://127.0.0.1:{port}/alert-hook",
                "webhook_secret": "evt-secret",
                "slack_webhook_url": "",
            },
        )
        assert r.status_code == 200

        with SessionLocal() as db:
            decoy = db.query(Decoy).filter(Decoy.status == "deployed").first()
            assert decoy is not None
            decoy_id = decoy.id

        # Benign touch -> low severity, must NOT dispatch
        r = client.post("/api/sensor/touch", json={"decoy_id": decoy_id, "actor_id": "backup-agent", "benign": True})
        assert r.status_code == 200
        assert not event.wait(timeout=0.3)
        assert len(received) == 0

        # High-severity non-benign alert via canary hit -> must dispatch asynchronously
        cr = client.post("/api/canary", json={"label": "notif-canary", "kind": "url", "host_id": "web-01"})
        assert cr.status_code == 201
        token = cr.json()["token"]
        hr = client.get(f"/c/{token}")
        assert hr.status_code == 200
        assert event.wait(timeout=3.0)
        assert len(received) == 1
        body = json.loads(received[0][2].decode("utf-8"))
        assert body["severity"] == "high"
        assert body["source"] == "canary"
    finally:
        client.put("/api/settings/notifications", json={"enabled": False, "webhook_url": "", "slack_webhook_url": "", "clear_secret": True})
        server.shutdown()
        server.server_close()
