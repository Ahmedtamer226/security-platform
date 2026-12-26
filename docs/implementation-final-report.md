# Implementation final report (2026-12-25)

Statuses follow `srs-compliance-matrix.md`, where each row has its evidence and limits. Per-batch detail: `implementation-progress.md`.
Verified = checked by tests; Integrated = also exercised across components; Implemented (unit) = code and focused tests, not yet proven on real systems.

| Requirement | Status | Matrix level | Files changed in this phase |
|---|---|---|---|
| M01-01 | Implemented | Integrated | blue/src/blue_team/integration/{assets,grc_client}.py, shared/fixtures/grc/assets.json, blue/fixtures/api01_assets.json |
| M01-02 | Implemented | Integrated | tests/e2e/blue_grc_e2e.py (latency check) |
| M01-03 | Implemented | Verified | (evidence only, no code change) |
| M01-04 | Implemented | Integrated | shared/fixtures/grc/assets.json, tests/e2e/ |
| M01-05 | Implemented | Verified | blue/src/blue_team/{persistence.py,service.py}, blue/src/blue_team/integration/{grc_client,incident}.py |
| M01-06 | Implemented | Implemented | frontend/src/workspaces/grc/{actions.tsx,flows.ts,pages/*}, frontend/src/workspaces/admin/pages/AiGovernancePage.tsx, frontend/src/api/http.ts, grc/app/main.py, blue/src/blue_team/{auth.py,api.py} |
| M02-01 | Implemented | Verified | none (already met) |
| M02-02 | Implemented | Verified | none (already met) |
| M02-03 | Implemented | Verified | none (already met) |
| M02-04 | Implemented | Verified | none (already met) |
| M02-05 | Implemented | Verified | none (already met) |
| M03-01 | Implemented | Verified | none (already met) |
| M03-02 | Implemented | Verified | none (already met) |
| M03-03 | Implemented | Verified | none (already met) |
| M03-04 | Implemented | Verified | none (already met) |
| M04-01 | Implemented | Verified | none (already met) |
| M04-02 | Implemented | Verified | none (already met) |
| M04-03 | Implemented | Verified | none (already met) |
| M04-04 | Implemented | Verified | none (already met) |
| M05-01 | Implemented | Implemented | blue/src/blue_team/collectors/receiver.py, blue/src/blue_team/api.py, blue/src/blue_team/normalizer.py, blue/docker-compose.blue.yml, .env.example |
| M05-02 | Partially Implemented (rest blocked) | Partial | blue/forwarder/Send-BlueEvents.ps1, blue/tests/unit/test_windows_forwarder.py |
| M05-03 | Implemented | Implemented | blue/src/blue_team/collectors/linux.py, blue/src/blue_team/normalizer.py |
| M05-04 | Implemented | Verified | none (already met) |
| M06-01 | Implemented | Verified | blue/src/blue_team/detection/rules.py |
| M06-02 | Implemented | Implemented | blue/src/blue_team/detection/{features,dataset,engine,ml}.py, blue/src/blue_team/samples.py, blue/src/blue_team/evaluation/confusion.py, blue/src/blue_team/triage/mitre_kb.json, blue/reports/*, frontend/src/shared/mitre.ts |
| M06-03 | Implemented | Integrated | blue/src/blue_team/detection/engine.py, blue/src/blue_team/integration/incident.py, blue/src/blue_team/service.py, shared/contracts/schemas/incident.schema.json, grc/app/schemas/incident.py, grc/app/modules/gateway/incident_service.py |
| M06-04 | Implemented | Implemented | blue/src/blue_team/triage/rag.py, blue/src/blue_team/service.py, frontend/src/api/blue.ts, frontend/src/workspaces/blue/IncidentDrawer.tsx |
| M06-05 | Implemented | Verified | none (already met) |
| M07-01 | Implemented | Implemented | blue/src/blue_team/soar/drivers/vendors.py, blue/src/blue_team/service.py, blue/config/blue.yaml |
| M07-02 | Implemented | Verified | blue/src/blue_team/{auth.py,api.py,service.py,config.py}, blue/src/blue_team/soar/{safety,playbook,intents}.py, blue/src/blue_team/web/index.html, blue/config/blue.yaml |
| M07-03 | Implemented | Verified | blue/src/blue_team/soar/{safety,playbook,intents}.py, grc/app/schemas/incident.py, shared/contracts/schemas/incident.schema.json, grc/app/modules/continuity/aar.py |
| M07-04 | Partially Implemented (rest blocked) | Partial | blue/src/blue_team/integration/retest.py, blue/src/blue_team/service.py, blue/src/blue_team/cli.py, frontend/src/workspaces/blue/{IncidentDrawer.tsx,pages/ValidationPage.tsx} |
| M08-01 | Implemented | Integrated | grc/app/baselines/*.txt, grc/app/modules/regulatory_rag/{baselines.py,catalog.py}, grc/app/{config.py,main.py}, grc/app/api/regulations.py, grc/app/modules/compliance/service.py, grc/docker-compose.grc.yml |
| M08-02 | Implemented | Implemented | grc/app/modules/regulatory_rag/{obligations.py,extraction.py,service.py}, grc/app/api/regulations.py, grc/app/modules/compliance/service.py |
| M08-03 | Implemented | Verified | none (already met) |
| M08-04 | Implemented | Implemented | grc/app/{models,schemas}/ai_model.py, grc/app/modules/ai_governance/service.py, grc/alembic/versions/0004_ai_model_governance.py, shared/fixtures/grc/ai_models.json |
| M09-01 | Implemented | Verified | none (already met) |
| M09-02 | Implemented | Implemented | grc/app/modules/compliance/service.py, grc/app/api/compliance.py, grc/app/schemas/compliance.py |
| M09-03 | Implemented | Implemented | grc/app/modules/compliance/{drift.py,service.py} |
| M09-04 | Implemented | Implemented | grc/app/modules/compliance/service.py |
| M10-01 | Implemented | Verified | grc/app/modules/risk_engine/methodologies.py, grc/app/api/risks.py, docs/grc/risk-methodology.md |
| M10-02 | Implemented | Implemented | grc/app/modules/risk_engine/threat_model.py, grc/app/api/risks.py |
| M10-03 | Implemented | Integrated | none (already met) |
| M10-04 | Implemented | Integrated | grc/app/modules/risk_engine/{service,dashboard}.py, grc/app/modules/gateway/incident_service.py, frontend/src/api/grc-read.ts, frontend/src/workspaces/grc/pages/PosturePage.tsx |
| M11-01 | Implemented | Verified | none (already met) |
| M11-02 | Implemented | Verified | none (already met) |
| M11-03 | Implemented | Verified | none (already met) |
| M12-01 | Implemented | Verified | none (already met) |
| M12-02 | Implemented | Verified | none (already met) |
| M12-03 | Implemented | Verified | frontend/src/workspaces/grc/pages/BreachPage.tsx, frontend/src/workspaces/grc/flows.ts |
| M12-04 | Implemented | Verified | none (already met) |

## Review fix pass (2026-12-25)

A review of the changed files found defects in the first implementation. Fixed:

- New alerts no longer disappear into closed or rejected incidents; recurrence opens a new incident that needs approval.
- A full telemetry store refuses the batch (503) instead of acknowledging and dropping it; unreadable lines are kept aside.
- The Windows forwarder recovers when the event log is cleared or recreated.
- Simulated containment cannot be resolved as a real incident.
- Blue reads need authentication; CORS is an allow-list; refused GRC posts are queued and retried.
- Asset fixture back to 15; CISO can upload frameworks; per-risk methodology selection; role-gated workspaces and a recorded Red operator; PDPL citation picker.
- Migration 0004 tested on populated data; downgrade refuses to delete recorded values; deployment order is in `docs/grc/api-integration-guide.md`.

M12-03 correction: the review proposed Partial. The PDPL clock works once the CISO configures the rule, so it is now Verified; no statutory period is seeded on purpose.

### ML detection, before and after tuning (hybrid; seed 42 / mean of 10 seeds)

| Set | Model | Precision | Recall | FPR | FNR |
|---|---|---|---|---|---|
| Test | before lateral features | 0.891 / 0.892 | 0.900 | 0.56% | 10% |
| Test | before tuning | 0.820 / 0.787 | 1.00 | 1.13% / 1.40% | 0% |
| Test | after tuning | 0.826 / 0.844 | 1.00 | 1.08% / 0.95% | 0% |
| Holdout | before tuning | 0.855 / 0.817 | not reported | 0.88% / 1.17% | not reported |
| Holdout | after tuning | 0.840 / 0.875 | not reported | 0.99% / 0.74% | not reported |

The improvement holds on the 10-seed average only. The shipped seed barely changes on test and is worse on holdout, and the false-positive rate has not returned to its level before the lateral-movement features. Settings were chosen on the validation set only; test results had been seen during the earlier review.

## Tests (last run)

| Suite | Result |
|---|---|
| Blue pytest | 135 passed |
| GRC pytest (offline container) | 240 passed |
| Red pytest | 2962 passed, 1 skipped |
| Frontend vitest / tsc | 124 passed / clean |
| Blue-GRC end to end | 18/18 |
| Ruff | style findings remain (mostly unused `noqa` comments) |

## Blocked

- **M05-02:** needs a lab Windows VM for the end-to-end run and an agreed host-overhead budget.
- **M07-04:** a real PoC replay needs the team's approval to use Red's live lab transport.

## Not proven

- No real Ollama/Chroma run for the new model-backed features (stubbed or disabled in tests).
- No real firewall, AD or syslog device.
- Only some of the new GUI forms were exercised in a browser.
- ML training and test data come from the same synthetic generator.

## Behaviour changes to tell the team

- Unregistered targets, external attacker IPs included, now need human approval.
- The GRC bootstrap admin cannot approve containment: create a `soc_analyst` or `ciso` user. Standalone Blue needs `BLUE_ANALYST_TOKEN`.
- Rebuild GRC and Blue together (contract additions `simulated`, `alert_explanations`, `recommendation_reason`; team sign-off needed; migration 0004).
- An already seeded GRC volume keeps its old assets and AI-model entries. A fresh one has 15 assets.
- Raw log lines are now stored in GRC. Syslog intake is unauthenticated: lab segment only.
- Lateral-movement detection raised ML-path false alarms (hybrid FP 11 to 21 on the test seed).
- Standalone Blue reads now need the analyst token; set `BLUE_CORS_ORIGINS` for other console origins.
- Integrated Red runs need a GRC red_operator or admin session (set `GRC_BASE_URL`).
- A Blue model from the earlier version is retrained on start.
- GRC CORS now also allows PUT.
