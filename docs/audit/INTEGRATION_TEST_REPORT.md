# Integration Test Report (Live)

**Commit:** `main` @ `64586ad` · **Mode:** `integrated` · **Stack:** running (9 containers).
**Hosts (loopback):** GRC `127.0.0.1:8001`, Red `:8002`, Blue `:8003`, Frontend `:8090`.
All calls used real service tokens from the git‑ignored `.env` (values not reproduced here).

Active exercise used: `2ac0ce87-fb44-4550-a635-0f9b8d0a8d89`.
Reference finding: `d96c45b4-db6b-44dd-9a58-4c64cd42e5a6` (asset `fafa96fe…`, the Juice Shop lab target).

---

## 1. Shared contracts & authentication
| Test | Request | Result | Verdict |
|---|---|---|---|
| API‑01 asset profile | `GET /api/v1/assets/profile` (Red token) | `200` — array of `{asset_id, hostname, ip_or_url, criticality_tier, mtd_minutes, rpo_minutes, applicable_standards}` | **PASS** (fields match M01‑02) |
| Auth — no token | `GET /api/v1/assets/profile` | `401` | **PASS** |
| Auth — bad token | `GET /api/v1/findings` (`X-Service-Token: deadbeef`) | `401` | **PASS** |

## 2. Red → GRC (API‑03) and persistence
| Test | Result | Verdict |
|---|---|---|
| POST verified chain finding | `201 {"status":"accepted","inherent_risk_updated":true}` | **PASS** (M01‑04 + M10‑03) |
| Read‑back (Blue token) `GET /api/v1/findings/{id}` | `200` — `verified:true`, `cwe:CWE-285`, `cvss:6.5`, `severity:medium` (GRC‑derived), `chain_steps`: 2, `poc.replay.status:verified`, SARIF present | **PASS** (API‑03R) |
| Schema‑invalid finding (missing fields) | `422 {"code":"not_verified","message":"verified must be true"}` | **PASS** (anti‑hallucination gate, M04‑03) |
| Malformed JSON body | `400` | **PARTIAL** — SRS E08 expects `422` for malformed; GRC returns `400` for unparseable JSON, `422` for schema‑invalid |
| Duplicate `finding_id` | Code path confirmed (`gateway/finding_service.py`: "duplicate finding_id → 409"). Live re‑POST of the *read model* returned `422` (server‑only fields like `received_at` rejected before dedup) | **CODE‑ONLY** for the 409 path (not re‑triggered live this pass) |

## 3. Blue → GRC (API‑04) and residual risk
| Test | Result | Verdict |
|---|---|---|
| POST incident referencing an unknown exercise | `404 "Unknown exercise_run_id"` | **PASS** (referential check) |
| POST incident referencing a finding on a different exercise | `422 "related finding must exist on the same asset and exercise"` | **PASS** (referential integrity) |
| POST incident referencing a bad `poc_retest` | `422 "poc_retest must reference a stored finding and its poc_id"` | **PASS** (referential integrity) |
| POST valid incident (linked to the real finding, active exercise) | `201 {"status":"accepted","residual_risk_updated":true}` | **PASS** (M01‑05 + M10‑04) |

## 4. GRC → Blue
- Blue pulls findings from GRC via **API‑03R** (`blue/src/blue_team/integration/grc_client.py:103` → `GET /api/v1/findings`), consumes **API‑01** assets, and tracks the active exercise (EX‑01). Architecture note in `integration/retest.py`: *"Get the verified findings of the exercise from GRC (API‑03R) — Blue never talks to Red."*
- **Verdict:** path is **code‑wired and correct**; the periodic live pull was not force‑triggered in this audit to avoid mutating Blue's incident state on the host.

## 5. Closed‑loop summary
`GRC (asset profile) → Red (verified chain → API‑03 → inherent risk ↑) → GRC → Blue (reads API‑03R → incident → API‑04 → residual risk ↑) → GRC` — **the core closed loop is live and evidenced.** This covers the Bonus rubric's "End‑to‑End Functional Integration" for the primary path (duplicate/out‑of‑order/evasion sub‑cases not exercised).

## Automated test suites (executed in this audit)
| Suite | How | Result |
|---|---|---|
| Red (`red/tests`, 60 files) | host `red/.venv` pytest | **2918 passed, 1 skipped** (skip = symlink perms) |
| Blue (`blue/tests`, 7 files) | host `blue/.venv` pytest | **81 passed** |
| Frontend (`frontend/tests`, 15 files) | `vitest run` | **85 passed** |
| GRC (`grc/tests`, 13 files) | — | **NOT RUN** — prod image excludes `pytest`/dev deps; no GRC venv on host. Reported, not marked PASS (audit rule 7). |
