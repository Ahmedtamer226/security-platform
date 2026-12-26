# Implementation progress (mandatory SRS M01-M12)

Started 2026-12-25 on `p2/chain-links`. Nothing committed. Running containers untouched.

## Batch 1: M07-02, M07-03, truthful containment status, M01-01/04/05

**Changed:** `blue/src/blue_team/{auth.py (new), persistence.py (new), api.py, service.py, config.py,
soar/{safety,playbook,intents}.py, integration/{assets,grc_client,incident}.py, web/index.html}`,
`blue/config/blue.yaml`, `blue/docker-compose.blue.yml`, `.env.example`,
`shared/fixtures/grc/assets.json`, `blue/fixtures/api01_assets.json`,
`shared/contracts/schemas/incident.schema.json`, `grc/app/schemas/incident.py`,
`grc/app/modules/continuity/aar.py`, `frontend/src/{api,app/auth,workspaces/blue,workspaces/dashboard}`,
`tests/e2e/` (new), tests and `docs/grc/api-integration-guide.md`.

**Contract change (additive):** `containment_status` gained `simulated` (only dry-run drivers ran).

**Results:** Blue 108 passed. GRC 223 passed. Frontend 121 passed, typecheck clean. E2E 16/16.
Ruff: only findings that predate this work remain. mypy is not installed in the Blue venv.

**Behaviour changes to know before redeploying**
- Containment of an unregistered target (including an external attacker IP) now waits for approval.
- GRC's bootstrap `admin` cannot approve containment: create a `soc_analyst` or `ciso` user.
- Standalone approval needs `BLUE_ANALYST_TOKEN`.
- Rebuild `grc` together with `blue`: an old GRC rejects `simulated`.
- A GRC data volume seeded earlier keeps the old registry (the loader fills an empty registry only).

**Limitations:** Blue read endpoints are unauthenticated; the protected list is configuration.

## Batch 2: M08-01 preloaded frameworks

**Changed:** `grc/app/baselines/*.txt` (7, new), `grc/app/modules/regulatory_rag/{baselines.py (new),catalog.py}`,
`grc/app/{config,main}.py`, `grc/app/api/regulations.py`, `grc/app/modules/compliance/service.py`
(an uploaded authorized copy replaces untouched summaries on import), `grc/docker-compose.grc.yml`,
`grc/tests/{conftest.py,test_baselines.py}`.

**Results:** full GRC suite passes (exit 0).

**Limitations:** summaries are team-written and need review against authorized copies; EG-PDPL uses
topic identifiers, not article numbers; NIST 800-53 and PCI DSS are selections. Not yet run against
the real Ollama embedder and Chroma store. `GRC_SEED_BASELINES=false` turns loading off.

## Batch 3: M07-04 truthful retest

**Changed:** `blue/src/blue_team/{service.py,integration/retest.py,cli.py,web/index.html}`,
`frontend/src/workspaces/blue/{IncidentDrawer,pages/ValidationPage}.tsx`, Blue tests.

**Results:** Blue 109 passed; frontend 121 passed, typecheck clean.

**Blocked:** real patch validation. No live replayer is connected, so `poc_retests` stays empty and
nothing auto-resolves; analysts resolve by hand. Unblocking needs approval to use Red's
`PinnedHTTPTransport` (`replay(..., live=True)`) through the lab proxy with a scope allowlist.

## Batch 4: M05-01 live intake, M05-03 real auditd

**Changed:** `blue/src/blue_team/collectors/{receiver.py (new),linux.py}`, `blue/src/blue_team/{api,service,normalizer}.py`,
`blue/docker-compose.blue.yml`, `.env.example`, `blue/tests/unit/{test_receiver.py (new),test_collectors.py}`.

**Limitations:** no run against a real FortiGate, Suricata or auditd host; syslog is plain UDP/TCP
(lab segment only); publishing the syslog port is a deployment step; intake files stop accepting
at 20 MB per source; no Cisco parser.

## Batch 5: M06-03 explanations to GRC

**Changed:** `blue/src/blue_team/{detection/engine.py,service.py,integration/incident.py,triage/rag.py}`,
`shared/contracts/schemas/incident.schema.json` (optional `alert_explanations`, `recommendation_reason`),
`grc/app/schemas/incident.py`, `grc/app/modules/gateway/incident_service.py`, tests.

**Results:** Blue 117 passed; GRC suite passes; integration test 17/17.

**Note:** the two fields are additive; rebuild `grc` with `blue` (an old GRC rejects unknown fields).
Raw log lines (up to 8 per alert, 400 characters each) are now stored in GRC.

## Batch 6: M05-02 forwarder

**Changed:** `blue/forwarder/Send-BlueEvents.ps1` (new), `blue/tests/unit/test_windows_forwarder.py` (new).

**Blocked:** running it on a lab Windows VM and measuring host overhead (no VM, no agreed budget).
Without a bookmark it starts at the newest record.

## Batch 7: M10-04 residual recalculation and deltas

**Changed:** `grc/app/modules/risk_engine/{service,dashboard}.py`, `grc/app/modules/gateway/incident_service.py`,
`grc/app/modules/compliance/service.py`, `grc/tests/test_integration_loop.py`,
`frontend/src/api/grc-read.ts`, `frontend/src/workspaces/grc/{pages/PosturePage.tsx,grc.module.css}`.

**Note:** risk history stores one event per incident revision (`incident.r<n>` internally, shown as
`incident`); no database migration. New audit action `risk.residual_increased`.

## Batch 8: M09-02 rationale drafting

**Changed:** `grc/app/modules/compliance/service.py`, `grc/app/api/compliance.py`,
`grc/app/schemas/compliance.py`, `grc/tests/test_mapping_draft.py` (new).
`POST /api/v1/compliance/mappings/draft-rationale`. GRC suite passes.

## Batch 9: Blue P1 (M06-01, M06-02, M06-04, M07-01)

**Changed:** `blue/src/blue_team/detection/{rules,features,dataset,engine,ml}.py`, `samples.py`, `evaluation/confusion.py`,
`triage/{rag.py,mitre_kb.json}`, `service.py`, `soar/drivers/vendors.py`, `config/blue.yaml`, `blue/reports/*` (regenerated),
`frontend/src/api/blue.ts`, `frontend/src/workspaces/blue/IncidentDrawer.tsx`, Blue tests.

**Results:** Blue 122 passed; evaluation reproducible (two identical runs).

**Changed numbers:** the confusion matrix now includes a lateral-movement attack. Hybrid precision 0.89 -> 0.80,
FP 11 -> 22, FN 0. Correlation rules do not detect lateral movement; only the ML model does.

## Batch 10: M08-02, M08-04

**Changed:** `grc/app/modules/regulatory_rag/{obligations.py (new),extraction.py,service.py}`, `grc/app/api/regulations.py`,
`grc/app/modules/compliance/service.py`, `grc/app/{models,schemas}/ai_model.py`, `grc/app/modules/ai_governance/service.py`,
`grc/alembic/versions/0004_ai_model_governance.py` (new, additive), `shared/fixtures/grc/ai_models.json`, `grc/tests/test_obligations.py`.

**Results:** GRC suite and migration test pass.

## Batch 11: M09-03, M09-04

**Changed:** `grc/app/modules/compliance/{drift.py (new),service.py}`, `grc/tests/test_drift.py`. GRC suite passes.
**Limitation:** the CWE-to-clause table is a team judgement to be reviewed; it covers injection, access-control and authentication weaknesses.

## Batch 12: M10-01, M10-02

**Changed:** `grc/app/modules/risk_engine/{methodologies.py,threat_model.py (new)}`, `grc/app/api/risks.py`, `docs/grc/risk-methodology.md`,
`grc/tests/{test_methodologies_threats.py,test_methodologies_and_spof.py,test_api_risk_engine.py}`. GRC suite passes.
**M12-03:** backend unchanged on purpose: the PDPL deadline is configured from indexed legal text, never built in. The countdown and the form are UI work.

## Batch 13: GRC workspace write workflows (M01-06, M12-03)

**Changed:** `frontend/src/workspaces/grc/{actions.tsx,flows.ts}` (new), all GRC pages, `AiGovernancePage.tsx`, `api/http.ts`,
`shared/mitre.ts` (T1021), frontend tests, `grc/app/main.py` (CORS allows PUT; without it four edits failed from a browser).

**Results:** tsc clean, frontend 123 passed, GRC suite passes. Browser check against a throwaway GRC: sign-in, add requirement,
set status (PUT), open breach case with running countdown, gap analysis, threat model, admin upload reaching PDF validation.
Not exercised in the browser: the remaining forms.

**Rollout:** GRC must be rebuilt for the new endpoints, the migration and CORS.

## Review fix pass

Review defects fixed and suites rerun; see `implementation-final-report.md`, section "Review fix pass". Earlier batch counts above are historical.
