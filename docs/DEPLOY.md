# MirageNet deployment guide

Two supported shapes. Both run the same image; production mode is selected by `APP_ENV=production`.

| | Demo / hackathon | Production-style |
|---|---|---|
| Auth | off (development) | on, enforced |
| Database | SQLite | Postgres + Alembic |
| Alerts to dashboard | in-process | Redis fan-out (multi-worker) |
| TLS | host provides | Caddy (automatic certificates) |

## 1. Local demo (no login)
```bash
docker compose up --build        # API :8000, UI :5173
```

## 2. Production-style stack (single host)
```bash
cp .env.production.example .env.production      # set SITE_ADDRESS, POSTGRES_PASSWORD, SECRET_KEY, ADMIN_PASSWORD
docker compose -f docker-compose.prod.yml --env-file .env.production up -d --build
```
Caddy terminates TLS and routes `/api`, `/ws`, `/c/*`, `/metrics`, `/docs` and the honey paths to the API; everything else goes to the SPA.
The API runs `alembic upgrade head` on every start (safe on databases created by older versions), then starts uvicorn.

**The API refuses to start in production** unless: `SECRET_KEY` is 32+ random characters, `CORS_ORIGINS` lists explicit origins, auth is not disabled, and `ADMIN_PASSWORD` is set (it creates the first admin when no users exist). Rotate the admin password by creating a new admin in the API and disabling the old account.

## 3. Render + Neon + Vercel (free-tier portfolio deployment)

**Neon (database).** Create a project, copy the connection string (`postgresql://...?sslmode=require`). Either the direct or the pooled (`-pooler`) host works; the app pings connections before use because Neon suspends idle compute.

**Render (API).** New > Blueprint > pick the repo (`render.yaml`, free plan). Set the `sync: false` variables:
| Variable | Value |
|---|---|
| `DATABASE_URL` | the Neon string above |
| `ADMIN_PASSWORD` | long random password (your private admin login) |
| `DEMO_PASSWORD` | optional: any password; publishes a one-click **analyst** demo login for visitors |
| `CORS_ORIGINS` | `https://<your-app>.vercel.app` (no trailing slash; add a custom domain with a comma) |
| `PUBLIC_BASE_URL` | `https://<your-service>.onrender.com` |

The container runs `alembic upgrade head` against Neon on every start, then seeds the 7 hosts and 60 cached decoys on first boot.

**Vercel (UI).** Import the repo, root directory `frontend`, framework Vite. Environment variables (build time):
`VITE_API_BASE_URL=https://<your-service>.onrender.com` and `VITE_WS_BASE_URL=wss://<your-service>.onrender.com`. Redeploy after changing them. Preview deployments get different URLs; CORS only allows the origins you list.

**Free-tier behaviour to expect and handle**
- Render free services sleep after ~15 minutes idle and take up to a minute to wake. The sign-in page says so. Keep it warm with a free uptime pinger (UptimeRobot / cron-job.org) hitting `https://<service>.onrender.com/api/ready` every 10 minutes before you share the link.
- Neon scales to zero; the first query after idle adds a second or two.
- One worker only (no Redis on the free tier): fine for demos.
- The public demo account is an analyst: it can run scenarios and play mode but cannot reset data, create API keys, or change scoring. Rotate `DEMO_PASSWORD` if the link is abused, and use your admin login to **Reset demo** before interviews.

## 4. Railway
`railway.json` builds the root `Dockerfile` and uses `/api/ready` as the health check. Add a Postgres plugin, then set the same variables as above.

## Operating notes
- **Scaling:** more than one API worker requires `REDIS_URL`; without it the WebSocket stream only reaches sockets held by the worker that handled the event. Rate limits are per process - add edge rate limiting (Caddy, a WAF) for multi-instance setups.
- **Real client IPs:** set `TRUSTED_PROXY_COUNT` to the number of reverse proxies in front of the API (1 for the bundled Caddy). With 0 the `X-Forwarded-For` header is ignored so it cannot be spoofed.
- **Metrics:** `GET /metrics` (Prometheus text) needs `Authorization: Bearer $METRICS_TOKEN` or an admin token. Series: `miragenet_http_requests_total`, `miragenet_http_request_seconds`, `miragenet_events_total`, `miragenet_alerts_total`, `miragenet_rate_limited_total`.
- **Logs:** `LOG_JSON=true` emits one JSON object per line with `request_id`.
- **Backups:** back up Postgres (`pg_dump`) and keep `SECRET_KEY`; losing the key only invalidates sessions, not data. API keys are stored hashed and cannot be recovered - re-issue them.
- **Upgrades:** pull, rebuild, restart; migrations run automatically. To roll back code, restore the database backup taken before the upgrade (migrations only add tables).
- **Browser tokens:** the dashboard keeps its JWT in `sessionStorage`; report downloads and the WebSocket send it as a query parameter (browsers cannot set headers there), so keep access logs private and the token lifetime short (`TOKEN_TTL_MINUTES`).
- **Body size:** requests over 1 MB are rejected (10 MB for `/api/adaption/*`). The check uses `Content-Length`; keep your proxy's own body limit enabled too.

## Pre-flight checklist
- [ ] `APP_ENV=production`, unique `SECRET_KEY`, strong `ADMIN_PASSWORD`
- [ ] HTTPS in front, `TRUSTED_PROXY_COUNT` matches your proxy chain
- [ ] `CORS_ORIGINS` is your real UI origin only
- [ ] Database backups scheduled; restore tested once
- [ ] `/metrics` scraped or blocked at the proxy
- [ ] Honey endpoints and canary callbacks reachable from where attackers would reach them, and isolated from internal services (see `docs/SENSORS.md`)
