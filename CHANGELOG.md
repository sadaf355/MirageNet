# Changelog

## 0.2.0 - Phases 10-12
- **Phase 10 (hardening):** roles + JWT login, host-scoped sensor API keys, production start-up guard, rate limits, body limit, security headers, JSON logs + request IDs, `/metrics`, `/api/ready`, Alembic (0001 baseline, 0002 new tables), Postgres + Redis support, CI workflow, non-root Docker image, production compose + Caddy, cleaned duplicate data/evidence trees and the broken `backend/Dockerfile`.
- **Phase 11 (real sensors):** canary tokens (URL/doc/DNS), host agent with inotify file-access detection and auth-log tail, honey accounts, extra honey endpoints, trusted-proxy client IP, Sensors screen.
- **Phase 12 (detection quality):** telemetry-derived actors, tunable scoring, allow-list (with expiry and built-in link-preview bots), real-sensor alert dedup, TP/FP feedback with advisory weight suggestion, expanded ATT&CK rules, regression harness.
- Behaviour with default settings is unchanged for the simulator (old vs new score path verified identical on 20,000 random inputs).
