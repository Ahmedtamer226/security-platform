# ADR-008: Incident v1.0 contract, KPI definitions and the replay clock (API-04, M07-04)

**Status:** Proposed - needs Hamo's confirmation for the KPI formulas · **Date:** 2026-12-18 · **Owner:** Youssef

## Decision

1. `shared/contracts/schemas/incident.schema.json` (JSON Schema 2020-12) is the contract;
   `blue_team.integration.incident.Incident` mirrors it and a contract test checks they
   have the same fields. `top_features` items are `{feature, value, shap}`.
2. **KPI formulas** (GRC's AAR must use the same):
   `mttd_sec = detected_at - attack_started_at`, `mttc_sec = contained_at - detected_at`,
   `mttr_sec = resolved_at - detected_at`.
3. **attack_started_at** = first API-02-tagged event of the exercise on the asset (STD
   s.6.3). Untagged attacks use the first evidence event; a rejected false positive has
   `null` (no MTTD).
4. **detected_at** = the moment the detection condition became true (rule `trigger_at`, or
   the last event of the first alerting ML window) + measured processing time. When Blue
   analyses recorded logs its clock is shifted onto the log timeline, so approvals and
   containment are measured on the same timeline.
5. **Approval rule:** the gate uses the more critical of (containment target tier,
   affected asset tier), so `approved_by` is always present for executed containment on
   tier 1-2 assets, as GRC validates.
6. **Revisions:** every state change resends the whole incident with `revision + 1`.
   Failures to reach GRC are retried (1 s, 3 s) then queued in `outbox.jsonl`; the outbox
   keeps only the highest revision per incident. Network errors, 5xx, 408 and 425 are
   resent on the next sync, then after 5 s doubling to 60 s; 429 waits for `Retry-After`.
   Any other refusal (422, 401, 403, 404 ...) is kept in `outbox.dead.jsonl` with status,
   reason and time and is not retried; `python -m blue_team requeue` sends it again.
