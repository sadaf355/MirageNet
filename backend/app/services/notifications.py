"""Outbound alert delivery (HMAC-SHA256 webhook & Slack incoming webhook) with retries and delivery log."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger("miragenet.notifications")

_DELIVERY_LOG: deque[dict[str, Any]] = deque(maxlen=50)
_LOG_LOCK = threading.Lock()

_CONFIG_KEY = "outbound_notifications"
_DEFAULT_CONFIG: dict[str, Any] = {
    "webhook_url": "",
    "webhook_secret": "",
    "slack_webhook_url": "",
    "enabled": False,
}


def _validate_url(value: Any, field: str) -> str:
    url = str(value or "").strip()
    if not url:
        return ""
    if not (url.startswith("http://") or url.startswith("https://")):
        raise ValueError(f"{field} must start with http:// or https://")
    if len(url) > 500:
        raise ValueError(f"{field} must be at most 500 characters")
    return url


def public_notification_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Return notification config without ever exposing the stored HMAC secret."""
    return {
        "enabled": bool(cfg.get("enabled", False)),
        "webhook_url": cfg.get("webhook_url", ""),
        "slack_webhook_url": cfg.get("slack_webhook_url", ""),
        "has_webhook_secret": bool(cfg.get("webhook_secret")),
    }


def get_notification_config(db) -> dict[str, Any]:
    from app.models import AppSetting

    row = db.get(AppSetting, _CONFIG_KEY)
    if row is None or not isinstance(row.value, dict):
        return dict(_DEFAULT_CONFIG)
    return {
        "enabled": bool(row.value.get("enabled", False)),
        "webhook_url": str(row.value.get("webhook_url") or ""),
        "webhook_secret": str(row.value.get("webhook_secret") or ""),
        "slack_webhook_url": str(row.value.get("slack_webhook_url") or ""),
    }


def set_notification_config(db, raw: dict[str, Any], updated_by: str) -> dict[str, Any]:
    from app.models import AppSetting

    existing = get_notification_config(db)
    webhook_url = _validate_url(raw.get("webhook_url", existing["webhook_url"]), "webhook_url")
    slack_url = _validate_url(raw.get("slack_webhook_url", existing["slack_webhook_url"]), "slack_webhook_url")
    enabled = bool(raw.get("enabled", existing["enabled"]))
    if raw.get("clear_secret"):
        secret = ""
    elif raw.get("webhook_secret"):
        secret = str(raw["webhook_secret"])
    else:
        secret = existing["webhook_secret"]

    cfg = {
        "enabled": enabled,
        "webhook_url": webhook_url,
        "webhook_secret": secret,
        "slack_webhook_url": slack_url,
    }
    row = db.get(AppSetting, _CONFIG_KEY)
    if row is None:
        db.add(AppSetting(key=_CONFIG_KEY, value=cfg, updated_at=datetime.now(timezone.utc), updated_by=updated_by))
    else:
        row.value, row.updated_at, row.updated_by = cfg, datetime.now(timezone.utc), updated_by
    db.commit()
    return cfg


def clear_delivery_log() -> None:
    with _LOG_LOCK:
        _DELIVERY_LOG.clear()


def get_delivery_log() -> list[dict[str, Any]]:
    with _LOG_LOCK:
        return list(_DELIVERY_LOG)


def _record_delivery(entry: dict[str, Any]) -> None:
    with _LOG_LOCK:
        _DELIVERY_LOG.appendleft(entry)


def sign_payload(secret: str, body: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _post_with_retries(url: str, body: bytes, headers: dict[str, str], retries: int = 3, timeout: float = 5.0) -> tuple[bool, int | None, str]:
    last_err = ""
    for attempt in range(1, retries + 1):
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return True, resp.status, "ok"
        except urllib.error.HTTPError as err:
            last_err = f"HTTP {err.code}"
            if 400 <= err.code < 500:
                return False, err.code, last_err
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
        if attempt < retries:
            time.sleep(0.2 * attempt)
    return False, None, last_err


def dispatch_alert_sync(config: dict[str, Any], payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Send alert payload to configured webhook and/or Slack URLs."""
    results: list[dict[str, Any]] = []
    ts = datetime.now(timezone.utc).isoformat()
    webhook_url = (config.get("webhook_url") or "").strip()
    webhook_secret = config.get("webhook_secret") or ""
    slack_url = (config.get("slack_webhook_url") or "").strip()

    if webhook_url:
        body = json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
        headers = {"Content-Type": "application/json", "X-MirageNet-Event": "alert"}
        if webhook_secret:
            headers["X-MirageNet-Signature"] = sign_payload(webhook_secret, body)
        ok, status, detail = _post_with_retries(webhook_url, body, headers)
        entry = {"timestamp": ts, "target": "webhook", "ok": ok, "status": status, "detail": detail}
        _record_delivery(entry)
        results.append(entry)

    if slack_url:
        slack_body = json.dumps({
            "text": f"*[MirageNet {payload.get('severity', 'high').upper()}]* {payload.get('title', 'Alert')} (host: `{payload.get('host_id', '?')}`, actor: `{payload.get('actor', '?')}`)",
        }).encode("utf-8")
        ok, status, detail = _post_with_retries(slack_url, slack_body, {"Content-Type": "application/json"})
        entry = {"timestamp": ts, "target": "slack", "ok": ok, "status": status, "detail": detail}
        _record_delivery(entry)
        results.append(entry)

    return results


def dispatch_alert_async(config: dict[str, Any], payload: dict[str, Any]) -> None:
    """Fire-and-forget background dispatch so record_event is never blocked."""
    if not config.get("enabled"):
        return
    if not (config.get("webhook_url") or config.get("slack_webhook_url")):
        return
    t = threading.Thread(target=dispatch_alert_sync, args=(dict(config), dict(payload)), daemon=True)
    t.start()
