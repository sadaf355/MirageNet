# MirageNet Measured Results

All numbers below were measured against a local `APP_ENV=production` API run (SQLite, 2026-12-19) because the live Render deployment timed out during readiness check.

## 1. Scenario Evaluation (`GET /api/eval`)

Executed all four bundled scenarios (`insider-data-theft`, `credential-lateral-movement`, `slow-scan-theft`, `benign-backup-noise`):

| Metric | Measured | Target | Notes |
| --- | --- | --- | --- |
| Mean observed detection rate | **100%** (`1.0`) | `1.0` | 3/3 malicious runs detected; 3/3 true-positive events, 0 false negatives |
| Timeline step F1 | **1.00** | `0.90` | Ordered matching against `data/scenarios` ground truth (event type, host, ATT&CK technique) |
| Benign high-severity alerts | **0** | `0` | `benign-backup-noise` emitted 0 false-positive events and 0 high-severity alerts |
| Time to first alert (scenario mean) | **0.173 s** | `1.0 s` | Min 0.062 s (`slow-scan-theft`), max 0.250 s (`credential-lateral-movement`) |
| Decoy enticement top-10 pass rate | _Pending Linux CI measurement_ | `0.70` | Skipped locally (`scikit-learn` Cython extension blocked by Windows Application Control); measured in GitHub Actions `backend` job on Ubuntu |

## 2. Sensor Alert Latency (`X-Sensor-Latency-Seconds`)

Measured across **200** sequential `POST /api/sensor/touch` requests against the local `APP_ENV=production` API:

- **p50 latency**: `109.7 ms` (`0.109733 s`)
- **p95 latency**: `284.1 ms` (`0.284104 s`)
- **Mean latency**: `127.6 ms` (`0.127616 s`)
- **Max latency**: `1026.4 ms` (`1.026395 s`)

## 3. Automated Test Suites

- **Backend (`pytest -q`)**: **88 passed** (0 failed).
- **Frontend E2E (`npx playwright test`)**: **1 passed** (15.0s; covers WelcomeSplash, `Run simulation`, Evaluation Lab, Live Alerts, Incidents, Sensors canary CRUD, axe-core critical accessibility check, and 390px mobile overflow check).

## 4. ATT&CK Regression Harness

Command: `python scripts/eval_attack_map.py --sessions 300`

- **Result**: `sessions=300 exact=100.0% precision=100.0% recall=100.0%` across 14 MITRE ATT&CK techniques (`T1005`, `T1021.002`, `T1021.004`, `T1041`, `T1074`, `T1078`, `T1078.004`, `T1083`, `T1110.001`, `T1213`, `T1485`, `T1552.001`, `T1565.001`, `T1595.002`).
- **Caveat**: The regression harness uses **self-authored labels**; this proves rule consistency against the simulator's own expectations, not real-world detection accuracy.

## 5. Adaption SDK vs. Local Cache Usage

As documented in [evidence/ADAPTION_USAGE.md](../evidence/ADAPTION_USAGE.md) and [data/adaption_evidence/job_manifest.json](../data/adaption_evidence/job_manifest.json):

- **Verified live Adaption dataset (read-only)**: Dataset ID `804c2643-496f-4951-9ff8-f7814c73071b` (`decoy_file_artifacts`, `499` rows, `status: succeeded`, evaluation `completed`, Grade **A**, `score_before: 9.0`, `score_after: 9.0`, `percentile_after: 33.0`) verified via `backend/scripts/run_adaption_live.py --read-only`.
- **Reproducible local cache**: Decoy Lab and simulation run in `"cache"` mode using `data/decoys.jsonl` (`192` retained rows from `200` generated in `data/adaption_evidence/uploaded_decoy_source.jsonl`, quality threshold `0.85`, scored by local `cache_rubric`).
- **Blocked live generation**: New `client.datasets.invent()` calls (`brief.txt` and `session_brief.txt`) returned `402 Payment Required` (`session_dataset_status: "not_run_out_of_credits"`).
