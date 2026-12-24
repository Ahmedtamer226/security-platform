# Full Project Audit — Integrated Red–Blue–GRC Platform

**Audit date:** 2026-12-24
**Audited commit:** `main` @ `64586ad` (merge of PR #2 `blue/import → main`), verified against the live remote.
**Auditor scope:** evidence-based review of the *merged* platform. No feature code, APIs, contracts, documentation, or branches were modified during this audit.
**SRS baseline:** `docs/reference/CNC_418_411_419_Enterprise_SRS (1).pdf` (v2.0 Enterprise Edition) — the source of truth for Phase 2.

Companion reports:
- [SRS_TRACEABILITY_MATRIX.md](SRS_TRACEABILITY_MATRIX.md) — requirement-by-requirement status.
- [INTEGRATION_TEST_REPORT.md](INTEGRATION_TEST_REPORT.md) — live API evidence.
- [DOCKER_RUNTIME_REPORT.md](DOCKER_RUNTIME_REPORT.md) — runtime/clean-start evidence.
- [RED_LIVE_VALIDATION_REPORT.md](RED_LIVE_VALIDATION_REPORT.md) — chain-planner wiring and live chain.

---

## Executive Summary

### What is working (verified by live evidence or executed tests)
- **The core closed loop GRC → Red → Blue → GRC runs live.** Red's verified 2‑step chain finding posts to GRC (API‑03 → `201 accepted`, `inherent_risk_updated: true`); Blue reads it back (API‑03R → `200`, full chain + SARIF); Blue's incident posts to GRC (API‑04 → `201 accepted`, `residual_risk_updated: true`). See INTEGRATION report.
- **API‑01 asset profile** returns the exact SRS fields (`criticality_tier`, `mtd_minutes`, `rpo_minutes`, `applicable_standards`) in `200`.
- **Anti‑hallucination gate is real.** GRC rejects unverified findings with `422 "verified must be true"`; the stored finding is `verified: true` with `poc.replay.status: verified`.
- **Auth works.** Missing/invalid service token → `401`.
- **Automated test suites pass** where runnable: **Red 2918 passed / 1 skipped**, **Blue 81 passed**, **Frontend 85 passed (15 files)**.
- **Docker:** ports bound to `127.0.0.1` only; lab networks `internal: true`; named volumes persist data across a restart (a stored finding survived `down`/`up`).

### What is partially working
- **M03‑03 multi‑step chain (Red):** the chain *executes live and is delivered to GRC*, but the **Chain Planner is not wired into the autonomous campaign/run path** — it runs only through the standalone script `red/lab/chain_attack.py`, which is **not baked into the Red image**. See RED_LIVE report. (Capability PASS, integration PARTIAL.)
- **E05‑01 FinOps:** Red tracks per‑run LLM token usage (`red/src/red_team/orchestrator/planner.py`, `llm-usage` volume) and the Admin UI has an LLM page, but cost/latency aggregation across all modules is not independently verified.

### What is broken or missing
- **Clean‑start ordering bug (IMPORTANT):** on a fresh `docker compose up`, **Blue starts before GRC is ready and fails its health check** (`GrcError: GET /api/v1/assets/profile ... Connection refused`). Root cause: **Blue has no `depends_on` on GRC** and only a ~4 s GRC retry budget (`backoff=(1.0, 3.0)`), shorter than GRC's cold start. A manual `docker compose up -d blue` recovers it. This violates "all services start successfully from a clean state." See DOCKER report.
- **Dead/duplicated UI assets:** `ui/platform.html` (103 KB) and `red/ui/console.html` are superseded by `frontend/` and are not served by any compose service (referenced only in `frontend/README.md` as "untouched").
- **Empty package:** `red/src/red_team/engines/` contains only `__init__.py`; the offensive domain logic actually lives in `red/src/red_team/orchestrator/` (`web_session.py`, `business_logic.py`, `api_mobile.py`, `llm.py`).

### What has NOT been verified
- **GRC modules beyond the gateway** (M08 RAG, M09 compliance mapping, M10‑01/02 ISRM/SPOF, M11 treatment optimizer, M12 BIA/AAR/breach): **code is present** but the **GRC test suite was not executed** (the production image excludes `pytest`/dev deps and no GRC virtualenv exists), and these features were **not exercised live** in this audit. Only the GRC gateway (API‑01/03/04) and the risk webhooks (M10‑03/04) were verified live.
- **M01‑03 (X‑Exercise‑Run‑ID / X‑Attack‑Stage correlation)** end‑to‑end on the wire, and the DEP‑02 "stripped before ML" guarantee, were not traced live.
- **M02‑04 LLM/ML red teaming** against a live LLM endpoint.
- **Most E‑modules (E01, E02, E03, E06, E08)** — stretch scope; not verified.

### Critical security concerns
- None that are exploitable in the integrated runtime were found. Positives observed: loopback‑only port binding, `internal: true` lab networks, service‑token auth enforced (`401` on bad token), verified‑only finding ingestion, referential‑integrity checks on incidents (`poc_retest`/`related_finding` must reference stored records). **One availability risk:** the Blue clean‑start race (above) can leave the SOC service down after an unattended boot.
- Note: the host `.env` holds real generated tokens and is correctly git‑ignored (not committed); `.env.example` carries no secrets.

### Exact remaining tasks, prioritized
| # | Severity | Task |
|---|---|---|
| 1 | **High** | Fix Blue clean‑start: add `depends_on: { grc: { condition: service_healthy } }` and/or widen Blue's GRC startup retry budget. |
| 2 | **High** | Decide M03‑03 integration: either wire the Chain Planner into the campaign/run path, or document it as a dedicated demo entrypoint and **bake `chain_attack.py` into the Red image**. |
| 3 | **Medium** | Stand up a GRC test environment and run `grc/tests` (13 files) to verify M08–M12; record results. |
| 4 | **Medium** | Verify M01‑03 correlation headers and the DEP‑02 "stripped before ML feature extraction" guarantee live. |
| 5 | **Low** | Remove dead UIs (`ui/platform.html`, `red/ui/console.html`) and the empty `red/src/red_team/engines/` package (separate cleanup PR). |
| 6 | **Low** | Add a root `README.md` (platform overview, architecture, run steps, ports, team/division). |

---

## Phase 1 — Component Inventory

### Repository layout (`main` @ `64586ad`)
```
blue/      red/      grc/      frontend/      shared/      lab/      docs/
docker-compose.yml    .env.example    .gitignore    ui/ (legacy)
```

### Red Team (CNC 418) — `red/src/red_team/`
| Area | Files | Maps to |
|---|---|---|
| Recon | `recon/` (crawler, discovery, har, js, openapi, surface, targets) | M02‑01 |
| Offensive engines | `orchestrator/web_session.py`, `business_logic.py`, `api_mobile.py`, `llm.py` | M02‑02..05 |
| Stateful chaining | `orchestrator/memory.py` (M03‑01), `context_inspector.py` (M03‑02), `chain_planner.py` (M03‑03), `governor.py` (M03‑04) | M03 |
| Verification | `verification/` (browser_probe=Playwright, oob_probe=OOB, timing_probe=blind SQLi, replay, promotion, assertions) | M04‑02/03 |
| Sandbox/allowlist | `scope/` (guard, transport, pinned_backend, resolver, correlation) | M04‑01 |
| Reporting | `reporting/` (SARIF 2.1.0) | M04‑04 |
| Services | `service/run_api.py` (run‑trigger API), `cli.py`, `campaign.py`, `grc/` (GRC client) | M01, API |
| **Disconnected** | `engines/` = empty; `chain_planner` not called by campaign; `lab/chain_attack.py` not in image; `red/ui/console.html` legacy | see findings |

### Blue Team (CNC 411) — `blue/src/blue_team/`
| Area | Files | Maps to |
|---|---|---|
| Collectors | `collectors/` (fortigate, windows, linux, suricata) | M05‑01..03 |
| Normalizer | `events.py`, `contracts/normalized_event.schema.json` | M05‑04 |
| Detection | `detection/rules.py` (M06‑01), `ml.py` (M06‑02 + SHAP/XAI M06‑03), `features.py`, `engine.py`, `dataset.py` | M06 |
| Evaluation | `evaluation/confusion.py` + `reports/threshold_tradeoff.png` | M06‑05 |
| SOAR | `soar/` (intents, playbook, drivers, safety=self‑DoS, vpatch) | M07 |
| Integration | `integration/grc_client.py` (API‑01/EX‑01/API‑03R/API‑04), `assets.py`, `incident.py`, `retest.py` | M01, M07‑04, M10 |
| API | `api.py` (`/api/v1/blue/*`), `service.py` | M01‑06 |

### GRC (CNC 419) — `grc/app/`
- **14 API routers** under `/api/v1/*`: assets, findings, incidents, exercises, risks, treatments, compliance, continuity (bia/aar/breach/csirt/sla), policies, regulations, ai‑models, auth, audit, health, dashboard.
- **Modules:** `ai_governance`, `approvals`, `asset_registry`, `compliance`, `continuity`, `gateway` (validation/finding/incident/exercise services), `policy`, `regulatory_rag`, `risk_engine`, `treatment`. Alembic migrations, SQLAlchemy models, Pydantic schemas, repositories.

### Frontend — `frontend/`
- React + Vite, nginx‑served. Workspaces: **red, blue, grc, admin, dashboard** (role‑separated → M01‑06). Talks to each service on its loopback port via a ports adapter.

### Shared & Lab
- `shared/contracts/` — finding / poc_replay / incident / attack_surface_map JSON schemas (`schema_version "1.0"`) + generated `platform_contracts` models.
- `shared/fixtures/grc/` — 13 synthetic assets, AI‑model registry, CSIRT, SLA, API‑04 example.
- `lab/proxy/` — shared lab proxy (Blue). `red/lab/` — Juice Shop fixtures, `chain_attack.py`, evidence.
- `docs/adr/` — 9 ADRs; `docs/{red,blue,grc}/` — per‑team reports.

### Duplicated / disconnected / unused (summary)
1. `ui/platform.html` + `red/ui/console.html` — legacy, not served (superseded by `frontend/`).
2. `red/src/red_team/engines/` — empty package.
3. `red/src/red_team/orchestrator/chain_planner.py` — not referenced by the campaign/run execution path (only by `lab/chain_attack.py` and unit tests).
4. `red/lab/chain_attack.py` — the live‑chain entrypoint is not baked into the Red image (must be `docker cp`‑ed in).
