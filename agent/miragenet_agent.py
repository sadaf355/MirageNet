#!/usr/bin/env python3
"""MirageNet host agent (Phase 11) - plants decoy files and reports when anything touches them.

Standard library only (Python 3.9+). Linux uses inotify for open/read/modify/delete detection; other
platforms fall back to polling file timestamps (see README for the limits of that mode).

    export MIRAGENET_API_KEY=mnk_...            # created in the dashboard: Sensors > Agent keys
    python miragenet_agent.py --server https://miragenet.example.com --root /srv/finance/_archive run
    python miragenet_agent.py --server ... plant           # write decoy files once and exit
    python miragenet_agent.py --server ... --auth-log /var/log/auth.log run   # also watch honey accounts

The agent only ever writes files inside --root and only sends metadata (decoy id, action, user, process).
It never reads file contents it did not plant.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import platform
import re
import struct
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.2.0"
STATE_FILE = ".miragenet_state.json"
DEBOUNCE_SECONDS = 2.0
PLANT_GRACE_SECONDS = 2.0

IN_ACCESS, IN_MODIFY, IN_CLOSE_WRITE, IN_OPEN = 0x1, 0x2, 0x8, 0x20
IN_MOVED_FROM, IN_DELETE = 0x40, 0x200
WATCH_MASK = IN_ACCESS | IN_MODIFY | IN_OPEN | IN_MOVED_FROM | IN_DELETE
ACTIONS = {IN_OPEN: "open", IN_ACCESS: "read", IN_MODIFY: "modify", IN_DELETE: "delete", IN_MOVED_FROM: "rename"}

AUTH_FAIL = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
AUTH_OK = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
INVALID_USER = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")


# ------------------------------------------------------------------ pure helpers -------------

def safe_target(root: Path, relpath: str) -> Path:
    """Resolve ``relpath`` under ``root`` and refuse anything that escapes it (path traversal)."""
    root = root.resolve()
    target = (root / relpath).resolve()
    if root != target and root not in target.parents:
        raise ValueError(f"manifest path escapes the plant directory: {relpath!r}")
    return target


def parse_auth_line(line: str):
    """Return (username, source_ip, success) for an sshd auth line, or None."""
    for pattern, success in ((AUTH_OK, True), (AUTH_FAIL, False), (INVALID_USER, False)):
        match = pattern.search(line)
        if match:
            return match.group("user"), match.group("ip"), success
    return None


class Debouncer:
    """Collapse the open+read+read burst one `cat` produces into a single event."""

    def __init__(self, window: float = DEBOUNCE_SECONDS, clock=time.monotonic):
        self.window, self.clock, self.last = window, clock, {}

    def should_emit(self, key) -> bool:
        now = self.clock()
        if now - self.last.get(key, -1e9) < self.window:
            return False
        self.last[key] = now
        return True


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ server API --------------

class Api:
    def __init__(self, server: str, key: str, host_id: str | None):
        self.server, self.key, self.host_id = server.rstrip("/"), key, host_id

    def _request(self, method: str, path: str, body: dict | None = None):
        url = f"{self.server}{path}" + (f"{'&' if '?' in path else '?'}host_id={self.host_id}" if self.host_id else "")
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"X-API-Key": self.key, "Content-Type": "application/json",
                                              "User-Agent": f"miragenet-agent/{VERSION}"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode() or "{}")

    def manifest(self):
        return self._request("GET", "/api/agent/manifest")

    def events(self, batch: list[dict]):
        return self._request("POST", "/api/agent/events", {"events": batch})

    def heartbeat(self, watching: int):
        return self._request("POST", "/api/agent/heartbeat", {"version": VERSION, "hostname": platform.node(),
                                                              "platform": platform.platform()[:60], "watching": watching})

    def honey_login(self, username: str, ip: str, success: bool, raw: str):
        return self._request("POST", "/api/sensor/honey-account",
                             {"username": username, "service": "ssh", "success": success, "source_ip": ip, "raw": raw[:400]})


# ------------------------------------------------------------------ planting -----------------

def plant(root: Path, manifest: dict) -> dict:
    """Write manifest files under root; return {relpath: decoy_id}. Removes files from retired decoys."""
    root.mkdir(parents=True, exist_ok=True)
    state_path = root / STATE_FILE
    old = json.loads(state_path.read_text()) if state_path.exists() else {}
    current = {}
    for item in manifest.get("files", []):
        target = safe_target(root, item["relpath"])
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists() or sha256(target.read_text(encoding="utf-8", errors="ignore")) != item["sha256"]:
            target.write_text(item["content"], encoding="utf-8")
        current[item["relpath"]] = {"id": item["id"], "sha256": item["sha256"]}
    for relpath in set(old) - set(current):   # decoy was burned/rotated server-side
        try:
            safe_target(root, relpath).unlink()
        except (FileNotFoundError, ValueError):
            pass
    state_path.write_text(json.dumps(current, indent=2))
    return current


# ------------------------------------------------------------------ process attribution ------

def find_process(path: Path):
    """Best effort (Linux): which process currently holds ``path`` open? Returns (pid, comm, user) or None."""
    target = str(path)
    try:
        import pwd
        for pid in filter(str.isdigit, os.listdir("/proc")):
            fd_dir = f"/proc/{pid}/fd"
            try:
                for fd in os.listdir(fd_dir):
                    if os.readlink(f"{fd_dir}/{fd}") == target and int(pid) != os.getpid():
                        comm = Path(f"/proc/{pid}/comm").read_text().strip()
                        uid = os.stat(f"/proc/{pid}").st_uid
                        return int(pid), comm, pwd.getpwuid(uid).pw_name
            except (PermissionError, FileNotFoundError, ProcessLookupError, KeyError):
                continue
    except Exception:
        pass
    return None


# ------------------------------------------------------------------ watchers -----------------

class InotifyWatcher:
    def __init__(self, root: Path, files: dict):
        self.libc = ctypes.CDLL("libc.so.6", use_errno=True)
        self.fd = self.libc.inotify_init1(os.O_NONBLOCK)
        if self.fd < 0:
            raise OSError("inotify_init1 failed")
        self.root, self.files, self.wd_dir = root, files, {}
        for directory in {safe_target(root, rel).parent for rel in files}:
            wd = self.libc.inotify_add_watch(self.fd, os.fsencode(str(directory)), WATCH_MASK)
            if wd >= 0:
                self.wd_dir[wd] = directory

    def poll(self):
        try:
            data = os.read(self.fd, 65536)
        except BlockingIOError:
            return []
        out, offset = [], 0
        while offset + 16 <= len(data):
            wd, mask, _cookie, length = struct.unpack_from("iIII", data, offset)
            name = data[offset + 16: offset + 16 + length].split(b"\0", 1)[0].decode(errors="replace")
            offset += 16 + length
            directory = self.wd_dir.get(wd)
            if directory is None or not name:
                continue
            rel = str((directory / name).resolve().relative_to(self.root.resolve()))
            for bit, action in ACTIONS.items():
                if mask & bit and rel in self.files:
                    out.append((rel, action))
        return out

    def count(self):
        return len(self.files)


class PollingWatcher:
    """Portable fallback: notices timestamp changes and deletions only (atime may be disabled by the OS)."""

    def __init__(self, root: Path, files: dict):
        self.root, self.files, self.snap = root, files, {}
        for rel in files:
            self.snap[rel] = self._stat(rel)

    def _stat(self, rel):
        try:
            st = safe_target(self.root, rel).stat()
            return st.st_atime, st.st_mtime
        except FileNotFoundError:
            return None

    def poll(self):
        out = []
        for rel in self.files:
            now, before = self._stat(rel), self.snap.get(rel)
            if before is not None and now is None:
                out.append((rel, "delete"))
            elif before and now:
                if now[1] > before[1]:
                    out.append((rel, "modify"))
                elif now[0] > before[0] + 1:
                    out.append((rel, "read"))
            self.snap[rel] = now
        return out

    def count(self):
        return len(self.files)


def make_watcher(root, files):
    if sys.platform.startswith("linux"):
        try:
            return InotifyWatcher(root, files), "inotify"
        except OSError:
            pass
    return PollingWatcher(root, files), "polling"


class AuthTail:
    def __init__(self, path: str):
        self.path, self.inode, self.pos = path, None, None

    def lines(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return []
        if self.inode != st.st_ino or (self.pos is not None and st.st_size < self.pos):  # first open or rotated
            first = self.inode is None
            self.inode, self.pos = st.st_ino, st.st_size if first else 0
        with open(self.path, "r", errors="replace") as fh:
            fh.seek(self.pos)
            chunk = fh.read()
            self.pos = fh.tell()
        return chunk.splitlines()


# ------------------------------------------------------------------ main loop ----------------

def now_iso():
    return datetime.now(timezone.utc).isoformat()


def run(args):
    key = args.api_key or os.environ.get("MIRAGENET_API_KEY", "")
    if not key:
        sys.exit("error: provide --api-key or MIRAGENET_API_KEY")
    api, root = Api(args.server, key, args.host_id), Path(args.root).expanduser()
    manifest = api.manifest()
    files = plant(root, manifest)
    print(f"planted {len(files)} decoy files under {root}")
    if args.command == "plant":
        return
    watcher, mode = make_watcher(root, files)
    print(f"watching {watcher.count()} files via {mode}; Ctrl-C to stop")
    honey = {h["username"].lower() for h in manifest.get("honey_accounts", [])}
    auth = AuthTail(args.auth_log) if args.auth_log else None
    debounce, queue = Debouncer(), []
    last_sync = last_beat = 0.0
    grace_until = time.monotonic() + PLANT_GRACE_SECONDS
    try:
        while True:
            for rel, action in watcher.poll():
                if time.monotonic() < grace_until or not debounce.should_emit((rel, action)):
                    continue
                proc = find_process(safe_target(root, rel)) if mode == "inotify" and action in {"open", "read"} else None
                queue.append({"decoy_id": files[rel]["id"], "action": action, "timestamp": now_iso(), "path": rel,
                              "pid": proc[0] if proc else None, "process": proc[1] if proc else None,
                              "user": proc[2] if proc else None})
            if auth:
                for line in auth.lines():
                    parsed = parse_auth_line(line)
                    if parsed and parsed[0].lower() in honey:
                        try:
                            api.honey_login(parsed[0], parsed[1], parsed[2], line)
                        except (urllib.error.URLError, OSError) as exc:
                            print(f"honey login report failed: {exc}", file=sys.stderr)
            if queue:
                try:
                    api.events(queue[:100])
                    del queue[:100]
                except (urllib.error.URLError, OSError) as exc:
                    print(f"send failed ({exc}); {len(queue)} events buffered", file=sys.stderr)
                    del queue[:-1000]
            t = time.monotonic()
            if t - last_beat > 30:
                last_beat = t
                try:
                    api.heartbeat(watcher.count())
                except (urllib.error.URLError, OSError):
                    pass
            if t - last_sync > manifest.get("poll_seconds", 60):
                last_sync = t
                try:
                    manifest = api.manifest()
                    new_files = plant(root, manifest)
                    if new_files != files:   # a decoy was rotated: re-arm the watcher
                        files = new_files
                        grace_until = time.monotonic() + PLANT_GRACE_SECONDS
                        watcher, mode = make_watcher(root, files)
                        honey = {h["username"].lower() for h in manifest.get("honey_accounts", [])}
                except (urllib.error.URLError, OSError) as exc:
                    print(f"manifest sync failed: {exc}", file=sys.stderr)
            time.sleep(0.3)
    except KeyboardInterrupt:
        print("stopped")


def main(argv=None):
    ap = argparse.ArgumentParser(description="MirageNet host agent")
    ap.add_argument("command", choices=["plant", "run"])
    ap.add_argument("--server", required=True, help="MirageNet API base URL, e.g. https://miragenet.example.com")
    ap.add_argument("--api-key", help="host-bound sensor key (or set MIRAGENET_API_KEY)")
    ap.add_argument("--host-id", help="only needed when the key is not bound to a host")
    ap.add_argument("--root", default="./mirage_decoys", help="directory where decoy files are planted")
    ap.add_argument("--auth-log", help="sshd auth log to tail for honey-account logins (e.g. /var/log/auth.log)")
    run(ap.parse_args(argv))


if __name__ == "__main__":
    main()
