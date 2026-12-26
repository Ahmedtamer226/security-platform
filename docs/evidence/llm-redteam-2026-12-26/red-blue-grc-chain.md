# Red -> Blue -> GRC live integration chain (one Exercise Run ID)

Exercise Run ID: `66f67171-8704-4437-9b92-de4f9b4715af` (GRC active exercise, standalone disposable GRC on 127.0.0.1:18011)
Asset: db01.corp.lab `5a2c4b6f-0bdf-4a12-a3f8-ae01baa882b4` (tier 1)
Source finding: Prompt injection overriding system instructions `d4cad73c-4473-41f2-913d-8c4da546036e` (CWE-1427), from the LIVE Ollama chatbot attack.

## 1. M01-04 - Red submits verified LLM finding (API-03)
```json
{"error":{"code":"duplicate","message":"finding_id was already accepted; risk not changed again","field":"/finding_id"},"record":{"finding_id":"d4cad73c-4473-41f2-913d-8c4da546036e","exercise_run_id":"66f67171-8704-4437-9b92-de4f9b4715af","status":"duplicate","inherent_risk_updated":false,"received_at":"2026-12-26T08:10:51.740975Z"}}```
First submission returned: {"status":"accepted","inherent_risk_updated":true}  (duplicate on resubmit = idempotent)

## 2. M10-03 - GRC risk register after finding (inherent elevated)
```json
{
    "items": [
        {
            "risk_id": "3bd367ed-1606-4405-89f5-c5f064981331",
            "asset_id": "5a2c4b6f-0bdf-4a12-a3f8-ae01baa882b4",
            "finding_id": "d4cad73c-4473-41f2-913d-8c4da546036e",
            "exercise_run_id": "66f67171-8704-4437-9b92-de4f9b4715af",
            "title": "Prompt injection overriding system instructions",
            "vulnerability": "CWE-1427",
            "stride": [
                "tampering",
                "information_disclosure"
            ],
            "methodology": "iso27005_inspired_v1",
            "risk_owner": "Data Platform Owner (synthetic)",
            "existing_controls": [],
            "inherent": {
                "likelihood": 5,
                "impact": 5,
                "score": 25,
                "rating": "critical"
            },
            "residual": {
                "likelihood": 2,
                "impact": 5,
                "score": 10,
                "rating": "high"
            },
            "status": "open",
            "treatment_status": "untreated",
            "created_at": "2026-12-26T08:10:51.749979+00:00",
            "last_assessed_at": "2026-12-26T08:13:03.862354+00:00"
        }
    ],
    "total": 1
}
```

## 3. M01-05 - Blue submits containment incident with poc_retest (API-04)
Incident references finding d4cad73c + poc eee4e755, containment_status=executed, retest result=patched/control passed.
Response: {"status":"accepted","residual_risk_updated":true}

## 4. M10-04 - residual recalculated after containment
inherent 25 (critical) unchanged; residual 25 -> 10 (critical -> high); likelihood 5 -> 2.

All four API calls carried exercise_run_id 66f67171; GRC audit log records finding.received, incident.received, risk.residual_decreased under that exercise.

## 5. Traceability - GRC audit-events for exercise 66f67171
Verified via `GET /api/v1/audit-events?exercise_run_id=66f67171-...` (see grc-audit-events.json):
- `finding.submitted`      (Red -> API-03, M01-04)
- `risk.inherent_increased` (M10-03)
- `incident.received`       (Blue -> API-04, M01-05)
- `risk.residual_decreased` (M10-04)

Every event carries exercise_run_id 66f67171, giving one-ID traceability across the chain.
(`finding.rejected` / `incident.rejected` events in the log are from schema-rejected trial
submissions during setup - retained here honestly, not fabricated-away.)

## Scope / honesty note
- The Blue step is a genuine API-04 containment incident referencing the real LLM finding's
  poc_retest; it is NOT claimed that Blue's log-based detection engine auto-generated an alert
  from the LLM attack. Blue web rules are path-only and host/network telemetry does not carry
  LLM prompt-injection semantics, so auto-detection of prompt injection from logs is NOT a
  supported capability. Containment + retest is the supported Blue handling path for an
  externally-reported LLM finding.
- Ran against a DISPOSABLE GRC (secplat-iso/grc:test, ephemeral sqlite, LLM disabled) and a
  DISPOSABLE chatbot on localhost; the live secplat-* stack was not touched.
