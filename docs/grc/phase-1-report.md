# GRC Phase 1 report: Foundation

## Delivered

- **M01 asset registry**: CRUD (soft delete), search and filters (tier, department,
  framework, status), per-asset risk profile and findings/incidents view; fixture of 13
  synthetic assets across all four tiers (`shared/fixtures/grc/assets.json`), with stable
  IDs and a dependency graph for Phase 2 SPOF modeling.
- **API-01** `GET /api/v1/assets/profile`: active assets, most critical first, 404 for
  an unknown `asset_id`.
- **Exercises**: create (409 if one is active, enforced by a partial unique index),
  active read (404 when none), end (requests the AAR: `aar_status: pending`). The fixed
  standalone exercise is created only in `MODE=standalone`.
- **API-03** findings with full contract validation (field rules, cross-field rules,
  CVSS 3.1 check, SARIF structure, placeholder-only secrets in PoCs); idempotent.
- **API-03R** findings list (cursor by `received_at`) and detail.
- **API-04** incidents with revisions (201 / 200 / 409 duplicate / 409 stale), tier 1–2
  approval check, MTT consistency checks, full revision history.
- **Live risk**: inherent risk on each verified finding; residual risk once per executed
  containment; history with before/after values.
- **Security**: service tokens (`hmac.compare_digest`, never logged, startup refuses weak
  or reused tokens); human logins (scrypt, server-side revocable sessions, login rate
  limit, constant-time username check); RBAC in the backend; audit log of auth attempts,
  denials, assets, findings, incidents, risk changes, exercises, users, with secrets
  scrubbed; JSON logs; security headers; body-size limit; CORS limited to the frontend.
- **Ops**: Dockerfile (Python 3.11 slim, non-root, healthcheck, installs from lock file),
  Compose entries for `grc` and `ollama` (loopback-only port, no Docker socket, read-only
  root FS), Alembic migration, GitHub Actions job (ruff, pytest with 80% gate, migration
  check, gitleaks), `.env.example`.

## Tests

Run on Hamo's machine on 24 Dec 2026 (Windows, Python 3.12.6, locked dependencies):
`pytest --basetemp=D:\secplat\.pytest-tmp --cov=app` → **73 passed, 0 failed, coverage 92%**
(target 80%).

| Suite | Tests | Result |
|---|---|---|
| CVSS 3.1, risk scoring | 13 | passed |
| Finding / incident contract validation | 23 | passed |
| Security, config, permission matrix, fixture | 10 | passed |
| API: API-01, exercises, API-03/03R, API-04, RBAC, login, audit | 25 | passed |
| Closed loop: exercise → API-01 → 03 → 03R → 04 → end (one exercise_run_id) | 1 | passed |
| Alembic migration matches the models | 1 | passed |

Manual check: the server started with uvicorn in standalone mode, and API-01 with Red's
service token returned the 13 fixture assets ordered by tier.

Bugs found and fixed during the first real runs: the test network guard blocked
Windows' asyncio loopback socket; a risk event could be written before its risk item
(foreign key order); test fixtures referenced the wrong asset ID for Juice Shop.

Not yet verified: `docker compose up` (blocked on free disk space), integrated mode with
the real Red and Blue services, and the lock files regenerated with Python 3.11.

## Needs your action before the first `docker compose up`

1. Regenerate `requirements.lock` and `requirements-dev.lock` with Python 3.11 (they were
   generated with 3.12) and commit them. The Dockerfile and CI install from them.
2. Free disk space on C: (or move Docker's disk image to D:) and run `docker compose up grc`.
3. Confirm the Ollama image tag in `docker-compose.yml` (pinned to `0.5.4`; pick the
   version the team agrees on).

## Needs team confirmation (Ahmed / Youssef)

| # | Item | What GRC does now |
|---|---|---|
| 1 | `/shared/contracts` was not available | Pydantic models handwritten from Standards §6. Regenerate from the JSON Schemas once merged and diff. |
| 2 | MTTR base is not defined | `mttr_sec = resolved_at − detected_at` (Youssef) |
| 3 | `xai_explanation.top_features` item shape | accepts strings or small objects, 1–10 items (Youssef) |
| 4 | 409 body: error envelope vs "original record" | both: `{"error": {...}, "record": {...}}` |
| 5 | CVSS score check | 422 if `cvss_score` ≠ CVSS 3.1 base score of the vector (Ahmed must compute per spec) |
| 6 | Error `field` format | JSON Pointer (`/cvss_score`), per Standards; master prompt example shows `cvss_score` |
| 7 | Chatbot asset | hostname `flask-lab-chat.lab`, URL `http://flask-lab.lab:5000/chat` (Ahmed) |
| 8 | Fixture asset IDs | Red and Blue fixtures must use the IDs in `assets.json` |
| 9 | Incident with no `related_finding_ids` | lowers all open risks on that asset in that exercise |
| 10 | `rolled_back` after `executed` | audited; residual risk is **not** raised again |
| 11 | Ending an already-ended exercise | 200 with the stored record (idempotent), not 409 |
| 12 | Body over 2 MB | 413 `payload_too_large` (code not in the frozen list) |
| 13 | OpenAPI version | FastAPI emits 3.1; SRS names 3.0 (instructor confirmation already open) |

## Next: Phase 2 (risk engine)

Pluggable methodologies (ISO 27005-, NIST 800-30-, OCTAVE-inspired), STRIDE and SPOF
inputs, risk dashboard endpoints (distribution, trends, by department/asset/framework).
