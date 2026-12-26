# Proposed commits for approval

Base `aeba1e43324627c2b6a7479953980839d2bcfe73`. Only the paths below are proposed. No deployment image, backup, database, local environment file, raw log, dependency tree, scratch automation or editor configuration is included. The migration was already tracked. No GRC source change is required.

## 1. Protect synthetic credential fields in representations

```
red/src/red_team/orchestrator/hypotheses.py
red/tests/unit/test_orchestrator_hypotheses.py
```

## 2. Keep unmapped Blue evidence visible

```
frontend/src/api/blue.ts
frontend/src/workspaces/admin/derive.ts
frontend/tests/blue.test.tsx
```

## 3. Use human GRC sessions and correct exercise, signing and treatment controls

```
frontend/src/api/grc.ts
frontend/src/api/hooks.ts
frontend/src/workspaces/grc/actions.tsx
frontend/src/workspaces/grc/flows.ts
frontend/src/workspaces/grc/pages/ExercisesPage.tsx
frontend/tests/auth.test.ts
frontend/tests/grc-actions.test.ts
```

## 4. Keep session controls visible on desktop

```
frontend/src/app/shell.module.css
```

## 5. Record acceptance results, screenshots and shared upgrade evidence

```
docs/qa-final/CHANGE-LIST.md
docs/qa-final/README.md
docs/qa-final/after.png
docs/qa-final/alerts.png
docs/qa-final/approvals.png
docs/qa-final/assets.png
docs/qa-final/before.png
docs/qa-final/bia-signed.png
docs/qa-final/blue-before.png
docs/qa-final/compare.png
docs/qa-final/dashboard.png
docs/qa-final/evaluation.png
docs/qa-final/events.png
docs/qa-final/exercises.png
docs/qa-final/gaps.png
docs/qa-final/incidents.png
docs/qa-final/indexed.png
docs/qa-final/ingest.png
docs/qa-final/knowledge.png
docs/qa-final/mapping.png
docs/qa-final/matrix.md
docs/qa-final/mitre.png
docs/qa-final/model.png
docs/qa-final/obligations.png
docs/qa-final/operator.png
docs/qa-final/pending.png
docs/qa-final/policy.png
docs/qa-final/posture.png
docs/qa-final/rationale.png
docs/qa-final/readback.json
docs/qa-final/recovery.png
docs/qa-final/regulations.png
docs/qa-final/results.txt
docs/qa-final/review.png
docs/qa-final/risks.png
docs/qa-final/routes.json
docs/qa-final/signed.png
docs/qa-final/targets.png
docs/qa-final/trace.png
docs/qa-final/treatment.png
docs/qa-final/upgrade/README.md
docs/qa-final/upgrade/browser.json
docs/qa-final/upgrade/comparison.json
docs/qa-final/upgrade/governance.png
docs/qa-final/upgrade/integration.json
docs/qa-final/upgrade/isolated-obligations.png
docs/qa-final/upgrade/obligations.png
docs/qa-final/upgrade/positive.json
docs/qa-final/upgrade/regression.txt
docs/qa-final/xai.png
```
