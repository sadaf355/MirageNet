# Real-world sensors (Phase 11)

MirageNet's simulator injects synthetic events. These sensors observe **real** interactions with decoys you deploy. Both feed the same pipeline (scoring, sessions, incidents, ATT&CK), so everything in the dashboard works for either.

Events from real sensors carry `source` (`agent`, `canary`, `honey_account`, `honey_endpoint`) and `simulated: false`; simulator events keep `simulated: true`. Repeat touches from real sensors are merged into one alert within `DEDUP_WINDOW_SECONDS` (default 60); simulator runs stay one-alert-per-event so scenarios remain deterministic.

## Authorisation and safety first
- Deploy decoys and honey accounts only on systems you own or are authorised to monitor, and tell your SOC/IT teams so they do not treat them as real assets.
- Honey endpoints and honey accounts must **never** grant access to anything real. The bundled lures return inert content; honey accounts must have no valid credentials anywhere.
- Put internet-facing lures (`/admin`, `/.env`, `/backup.zip`, canary callbacks) in an isolated segment or separate host name. A decoy that shares a network with real services is an entry point.
- The agent runs unprivileged, writes only under `--root`, refuses manifest paths outside it, and sends metadata only (decoy id, action, user, process, pid).

## 1. Canary tokens
Dashboard: **Sensors > Canary tokens**. Three types:
- **URL** - a secret link `https://<host>/c/<token>`. Put it in a wiki page, shared drive note or e-mail.
- **Document pixel** - an `<img>` tag for HTML documents/e-mails; fires when the document is rendered with images on.
- **DNS** - `<token>.<CANARY_DNS_DOMAIN>`. Run an authoritative DNS server for that zone and forward queries to `POST /api/canary/dns-event` (sensor key) with `{"qname","source_ip","qtype"}`.

Unknown tokens return the same 1x1 GIF as valid ones, so the endpoint cannot be used to test which tokens exist. Known link-preview and mail-scanner agents (Slackbot, Outlook, Proofpoint, ...) are down-scored by the built-in allow-list instead of paging analysts. Source IP comes from the connection, or from `X-Forwarded-For` only when `TRUSTED_PROXY_COUNT` says how many proxies you run.

A canary alert is high severity by default (a secret link should never be opened). It carries no ATT&CK technique unless the evidence supports one.

## 2. Host agent
`agent/miragenet_agent.py` - Python 3.9+, standard library only.

```bash
# 1. Dashboard: Sensors > Agent keys > create a key bound to the host (shown once)
# 2. On the host:
export MIRAGENET_API_KEY=mnk_...
python miragenet_agent.py --server https://miragenet.example.com --root /srv/finance/_archive run
```
- `plant` fetches the manifest (decoys deployed to this host) and writes the files; `run` also watches them and re-syncs every 60 s, removing files of burned decoys and planting their replacements.
- Linux: inotify reports open, read, modify, delete and rename; the agent best-effort attributes the process and OS user by scanning `/proc/*/fd`, which is racy for very short reads. Events caused by planting are ignored.
- macOS/Windows: polling fallback sees modify/delete and, where the OS updates access times, reads. NTFS and many macOS volumes do not update atime, so reads can be missed. Prefer Linux or an EDR integration for those hosts.
- `--auth-log /var/log/auth.log` also tails sshd lines and reports logins for usernames registered as honey accounts.
- The agent cannot detect a read that happens before it starts, or by a process that copies the file without opening it through the watched path (for example a raw block-device read). It is a tripwire, not a forensic recorder.

Run it under systemd as a dedicated user:
```ini
[Service]
User=mirage-agent
EnvironmentFile=/etc/miragenet/agent.env
ExecStart=/usr/bin/python3 /opt/miragenet/miragenet_agent.py --server https://miragenet.example.com --root /srv/finance/_archive run
Restart=always
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/srv/finance/_archive
```
(Add `ReadOnlyPaths=/var/log/auth.log` and group read access if you use `--auth-log`.)

## 3. Honey accounts
**Sensors > Honey accounts** registers usernames (SSH, AD, cloud key id, web). Anything that forwards authentication events can call `POST /api/sensor/honey-account` with a sensor key:
```json
{"username":"svc_backup_admin","service":"ssh","success":false,"source_ip":"203.0.113.9"}
```
Only registered names raise alerts; every other login returns `{"matched": false}`. A successful login is high severity. Five or more failures in five minutes from one source add ATT&CK T1110.001.

## 4. Honey HTTP endpoints
`/admin`, `/backup.zip`, `/.env`, `/.git/config`, `/server-status`, `/wp-login.php`, `/phpinfo.php` are served by the API (route them from your public reverse proxy; the bundled `Caddyfile` does). `/.env` serves a deployed decoy so any credential reused later is attributed to its token. Hits are low/medium severity by score (internet scanners are noisy); tune with the allow-list and scoring settings.

## 5. Tuning loop
1. Review alerts in **Live Alerts**; mark each *true positive*, *false positive* or *expected activity* (optionally allow-listing the IP, actor, user, process or user-agent, with an expiry).
2. After 10+ labelled alerts with 3+ of each verdict, **Sensors > Scoring > Suggest from feedback** proposes new weights. They are advisory; review and save.
3. Scoring changes apply to new events only. Admin role is required to change weights.

## 6. Outbound notifications
**Sensors > Notifications** (admin-only, stored in `app_settings`) configures asynchronous, non-blocking delivery for high-severity, non-benign alerts:
- **Webhook URL** & **HMAC secret**: posts JSON alert payloads with `X-MirageNet-Event: alert` and `X-MirageNet-Signature: sha256=<hex>` (HMAC-SHA256 over the raw request body). Secrets are never returned by the API after saving.
- **Slack webhook URL**: posts a formatted summary message to a Slack incoming webhook.
- **Send test notification** (`POST /api/settings/notifications/test`) and the **delivery log** in **Sensors > Notifications** let admins verify connectivity and inspect recent delivery outcomes (`Delivered` / `Failed`, HTTP status, and error detail).

## Known limits (be honest with stakeholders)
- Real sensors are only as good as where decoys are placed; MirageNet does not discover assets or deploy to endpoints for you.
- ATT&CK mapping is rule-based on observed facts; the regression harness uses self-authored labels and proves consistency, not real-world accuracy.
- The suggestion heuristic is not a trained model and needs enough balanced labels to say anything useful.
