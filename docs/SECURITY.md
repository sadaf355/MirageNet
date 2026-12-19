# MirageNet Security Architecture & Threat Model

## Scope
MirageNet consists of:
- **Backend API** (`backend/app/`): FastAPI service handling deception artifacts, sensor ingestion, correlation, incident reconstruction, and authentication.
- **Frontend Dashboard** (`frontend/src/`): React + TypeScript SPA communicating over HTTP/WebSockets with bearer tokens.
- **Host Agent** (`agent/miragenet_agent.py`): Minimal Python agent that plants decoy files inside a designated `--root` directory and reports metadata-only events.

## Threat Model & Mitigations

| Area | Threat | Mitigation | Severity |
| --- | --- | --- | --- |
| **JWT & Sessions** | Forged or `alg=none` JWTs, expired tokens | HS256-only verification with `SECRET_KEY` (>= 32 chars in production), explicit `exp` validation, `alg=none` rejected (`app/security.py`). | High |
| **Role-Based Access Control** | Privilege escalation by viewer/analyst/sensor | `require_role` enforces `viewer < analyst < admin`; sensor API keys (`mnk_...`) are rejected with `403` on dashboard endpoints and scoped to `host_id` on agent endpoints. | High |
| **WebSocket Auth** | Unauthenticated `/ws/alerts` subscription | Token passed via `?access_token=` is validated on handshake before `accept()` when `auth_required` is enabled. | Medium |
| **API Key Storage** | Database leak exposing plaintext sensor keys | Keys are generated with `secrets.token_urlsafe`, stored only as SHA-256 hashes (`key_hash`) with a short `prefix`, and support immediate revocation. | High |
| **Proxy & Rate Limiting** | `X-Forwarded-For` spoofing bypassing rate limits | `TRUSTED_PROXY_COUNT` controls right-to-left proxy hop parsing (`app/netutil.py`); sliding-window rate limiters protect `/api/auth/login` and public lure endpoints. | Medium |
| **Request Size & DoS** | Oversized payloads or chunked bodies | `edge_guard` middleware enforces `MAX_REQUEST_BYTES` on `Content-Length` and body reads. | Medium |
| **CORS** | Arbitrary origin credential/token theft | `APP_ENV=production` refuses `CORS_ORIGINS=*` and requires explicit origin allow-lists. | High |
| **SQL Injection & Path Traversal** | Malicious SQL or `../` in agent manifests/exports | SQLAlchemy ORM parameterized queries throughout; host agent validates all manifest paths stay within `--root` (`os.path.realpath` prefix check). | High |
| **XSS / UI Injection** | Malicious canary labels or honey account names | React JSX auto-escapes all rendered strings; zero uses of `dangerouslySetInnerHTML`. | Medium |
| **Secrets in Git** | Committed credentials or signing keys | `.env` is gitignored; `APP_ENV=production` refuses startup with default/placeholder `SECRET_KEY` or `ADMIN_PASSWORD`. | Critical |
| **Container Hardening** | Root execution in Docker | Production `Dockerfile` runs as a non-root user. | Medium |

## Known Limits
- **Public Demo Analyst Account**: When `DEMO_PASSWORD` is configured for public demos, any visitor signing in as `demo` (`analyst` role) can run scenarios, submit alert verdicts, and create/delete non-admin items (e.g. canaries), though `admin`-only actions (`/api/reset`, `/api/auth/api-keys`, `/api/settings/scoring`) remain blocked (`403`).
- **Query-String Token on GET/WS**: `access_token` query parameters are used for WebSocket handshakes and browser file-download links because browsers cannot attach custom `Authorization` headers to those requests; ensure TLS (`https://` / `wss://`) is used in production and access logs scrub query strings.
