"""Stdlib-only deployment verification script for MirageNet API."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

SCENARIOS = [
    "insider-data-theft",
    "credential-lateral-movement",
    "slow-scan-theft",
    "benign-backup-noise",
]


def _request(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: dict | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, str], bytes]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = dict(headers or {})
    if data is not None and "Content-Type" not in req_headers:
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def _ws_connect_and_read_connected(api_url: str, token: str, timeout: float = 10.0) -> tuple[bool, str]:
    parsed = urllib.parse.urlparse(api_url)
    use_tls = parsed.scheme == "https"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if use_tls else 80)
    base_path = parsed.path.rstrip("/")
    path = f"{base_path}/ws/alerts?access_token={urllib.parse.quote(token, safe='')}"

    raw_sock = socket.create_connection((host, port), timeout=timeout)
    sock: socket.socket = raw_sock
    if use_tls:
        ctx = ssl.create_default_context()
        sock = ctx.wrap_socket(raw_sock, server_hostname=host)
    try:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        host_header = f"{host}:{port}" if parsed.port else host
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        sock.sendall(req.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                return False, "connection closed during handshake"
            buf += chunk
        header_bytes, rest = buf.split(b"\r\n\r\n", 1)
        status_line = header_bytes.decode("latin1").splitlines()[0]
        if "101" not in status_line:
            return False, f"handshake failed: {status_line}"

        # Read first WebSocket frame
        while len(rest) < 2:
            rest += sock.recv(4096)
        b1, b2 = rest[0], rest[1]
        length = b2 & 0x7F
        idx = 2
        if length == 126:
            while len(rest) < 4:
                rest += sock.recv(4096)
            length = int.from_bytes(rest[2:4], "big")
            idx = 4
        elif length == 127:
            while len(rest) < 10:
                rest += sock.recv(4096)
            length = int.from_bytes(rest[2:10], "big")
            idx = 10
        while len(rest) < idx + length:
            rest += sock.recv(4096)
        payload = rest[idx : idx + length].decode("utf-8", errors="replace")
        try:
            msg = json.loads(payload)
            ok = msg.get("type") == "connected" or "connected" in payload.lower()
        except json.JSONDecodeError:
            ok = "connected" in payload.lower()
        return ok, payload[:120]
    finally:
        try:
            sock.close()
        except OSError:
            pass


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify a running MirageNet API deployment.")
    parser.add_argument("--api", required=True, help="Base API URL, e.g. http://127.0.0.1:8000")
    parser.add_argument("--origin", required=True, help="Allowed frontend origin, e.g. http://localhost:5173")
    args = parser.parse_args()

    api = args.api.rstrip("/")
    origin = args.origin.rstrip("/")
    admin_pw = os.environ.get("ADMIN_PASSWORD", "")
    demo_pw = os.environ.get("DEMO_PASSWORD", "")

    results: list[tuple[str, bool, str]] = []

    def record(name: str, ok: bool, detail: str) -> None:
        results.append((name, ok, detail))

    # 1. GET /api/ready
    code, _, body = _request(f"{api}/api/ready")
    record("GET /api/ready", code == 200, f"status={code}")

    # 2. GET /api/auth/config
    code, _, body = _request(f"{api}/api/auth/config")
    record("GET /api/auth/config", code == 200, f"status={code}")

    # 3. CORS preflight
    code, hdrs, _ = _request(
        f"{api}/api/alerts",
        method="OPTIONS",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "Authorization",
        },
    )
    acao = hdrs.get("access-control-allow-origin", "")
    record("CORS preflight", code in (200, 204) and acao == origin, f"status={code} allow-origin={acao!r}")

    # 4. Unauthenticated GET /api/alerts -> 401
    code, _, _ = _request(f"{api}/api/alerts")
    record("Unauth GET /api/alerts -> 401", code == 401, f"status={code}")

    # 5. Login works (admin)
    admin_token = ""
    if admin_pw:
        code, _, body = _request(f"{api}/api/auth/login", method="POST", body={"username": "admin", "password": admin_pw})
        if code == 200:
            admin_token = json.loads(body).get("access_token", "")
        record("Admin login", code == 200 and bool(admin_token), f"status={code}")
    else:
        record("Admin login", False, "ADMIN_PASSWORD env not set")

    auth_hdr = {"Authorization": f"Bearer {admin_token}"} if admin_token else {}

    # 6. GET /api/overview with token
    code, _, _ = _request(f"{api}/api/overview", headers=auth_hdr)
    record("GET /api/overview", code == 200, f"status={code}")

    # 7. Every scenario runs
    for sc in SCENARIOS:
        code, _, _ = _request(f"{api}/api/scenarios/{sc}/run", method="POST", headers=auth_hdr)
        record(f"Scenario {sc}", code == 200, f"status={code}")

    # 8. WebSocket /ws/alerts?access_token=...
    if admin_token:
        ws_ok, ws_detail = _ws_connect_and_read_connected(api, admin_token)
        record("WS /ws/alerts connected", ws_ok, ws_detail)
    else:
        record("WS /ws/alerts connected", False, "no admin token")

    # 9. POST /api/sensor/touch with X-Sensor-Latency-Seconds
    decoy_id = ""
    dcode, _, dbody = _request(f"{api}/api/decoys", headers=auth_hdr)
    if dcode == 200:
        for d in json.loads(dbody):
            if d.get("status") == "deployed":
                decoy_id = d.get("id", "")
                break
    if decoy_id:
        code, hdrs, _ = _request(
            f"{api}/api/sensor/touch",
            method="POST",
            headers=auth_hdr,
            body={"decoy_id": decoy_id, "actor_id": "verify-deploy"},
        )
        lat = hdrs.get("x-sensor-latency-seconds", "")
        record("POST /api/sensor/touch latency", code == 200 and bool(lat), f"status={code} X-Sensor-Latency-Seconds={lat!r}")
    else:
        record("POST /api/sensor/touch latency", False, f"no deployed decoy found (GET /api/decoys status={dcode})")

    # 10. /metrics is 403 without a token
    code, _, _ = _request(f"{api}/metrics")
    record("Unauth GET /metrics -> 403", code == 403, f"status={code}")

    # 11. Demo analyst gets 403 on POST /api/reset
    if demo_pw:
        code, _, body = _request(f"{api}/api/auth/login", method="POST", body={"username": "demo", "password": demo_pw})
        demo_token = json.loads(body).get("access_token", "") if code == 200 else ""
        if demo_token:
            rcode, _, _ = _request(f"{api}/api/reset", method="POST", headers={"Authorization": f"Bearer {demo_token}"})
            record("Demo POST /api/reset -> 403", rcode == 403, f"status={rcode}")
        else:
            record("Demo POST /api/reset -> 403", False, f"demo login failed status={code}")
    else:
        record("Demo POST /api/reset -> 403", False, "DEMO_PASSWORD env not set")

    # Print table
    width = max(len(r[0]) for r in results) + 2
    print(f"{'CHECK'.ljust(width)} {'STATUS':<8} DETAIL")
    print("-" * (width + 40))
    failed = 0
    for name, ok, detail in results:
        status = "PASS" if ok else "FAIL"
        if not ok:
            failed += 1
        print(f"{name.ljust(width)} {status:<8} {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
