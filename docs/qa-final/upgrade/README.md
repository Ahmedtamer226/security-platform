# Shared GRC deployment and migration 0004

**26 December 2026 · Successful.** The local service runs the current GRC source from aeba1e43324627c2b6a7479953980839d2bcfe73. Only GRC was replaced during this upgrade. The existing data and uploads volumes remain mounted. Docker reported Red, Blue, GRC and frontend healthy. No volume was deleted and no database was reset.

## Recovery point

- The previous Docker image is retained as `secplat/grc:pre0004-aeba1e4` with ID `b070871c21a3a7274d8863f2b6ab51cc64f9a8c8ed0651cbc9621bbc062fb3bd`.
- The offline Docker volume `secplat_grc_pre0004_20261226_aeba1e4` contains `snapshot/data`, `snapshot/uploads`, a standalone `snapshot/grc-0003.sqlite` and a root-level `manifest.json`. The uploads directory was empty. The volume contains sensitive database material and stays outside the repository. It is local to this Docker host.
- Standalone database SHA-256 is `40a3d35b308c0cbe83430f4bc39fa74e90bf889c13e7bc93900e7e663b3407e4`. The backup was made with GRC stopped and no running database volume consumer. File hashes were checked against the source. SQLite backup ran from a separate copy of the stopped data. The standalone copy matched all original rows, passed SQLite integrity and foreign-key checks, and restored to a temporary filesystem for a successful migration rehearsal with networking disabled.
- Recovery procedure if separately authorized: mount the backup read-only, verify the manifest and checksum, and restore into **fresh** data and uploads volumes with the original service ownership (UID/GID 10001). Start the preserved 0003 image in isolation against those volumes. Confirm revision, integrity and the before counts below before any cutover. Keep the upgraded volumes intact. A return to this snapshot would omit subsequent records.

## Migration and continuity

Alembic history was `0001_phase1 → 0002_phase3 → 0003_phases_4_6`. The candidate added exactly `0004_ai_governance`. The previous database was at 0003, and the running service now reports 0004 at head. The deployed image ID is `192c338b3cd3ff41b2d888fe904008c1b56166851780bce668f3345dace5f8e7` under `secplat/grc:1.0.0`.

The schema change added three non-null AI governance columns. The Alembic version value advanced as intended. The verification compared multisets of all original column values in every other table, including duplicates. Counts were unchanged immediately after migration and every original row remained present after startup and verification. SQLite integrity returned **ok** and foreign-key violations were **zero** before, during rehearsal, after migration and at final readback.

[Machine-readable comparisons](comparison.json)

| Table | Before | Immediately after 0004 | After startup and checks |
|---|---:|---:|---:|
| after_action_reviews | 0 | 0 | 0 |
| ai_models | 4 | 4 | 4 |
| alembic_version | 1 | 1 | 1 |
| approval_events | 0 | 0 | 0 |
| approval_requests | 0 | 0 | 0 |
| assets | 16 | 16 | 16 |
| audit_events | 89 | 89 | 103 |
| bia_records | 0 | 0 | 0 |
| bia_versions | 0 | 0 | 0 |
| breach_notifications | 0 | 0 | 0 |
| breach_rules | 1 | 1 | 1 |
| compliance_requirements | 0 | 0 | 319 |
| control_mappings | 0 | 0 | 0 |
| csirt_members | 7 | 7 | 7 |
| exercises | 1 | 1 | 1 |
| findings | 2 | 2 | 2 |
| incident_assignments | 0 | 0 | 0 |
| incident_revisions | 1 | 1 | 1 |
| incidents | 1 | 1 | 1 |
| policies | 0 | 0 | 0 |
| policy_versions | 0 | 0 | 0 |
| regulatory_chunks | 0 | 0 | 319 |
| regulatory_documents | 0 | 0 | 7 |
| risk_events | 3 | 3 | 3 |
| risk_items | 2 | 2 | 2 |
| sla_documents | 0 | 0 | 0 |
| treatment_plans | 0 | 0 | 0 |
| user_sessions | 15 | 15 | 17 |
| users | 1 | 1 | 1 |

The current configuration enabled automatic baseline indexing. Startup added seven regulatory documents, 319 chunks, 319 requirements and seven audit entries. The final audit delta also included two logins, two logouts and three authentication failures recorded during checks. Both new sessions were revoked. No original session was altered. The original approval tables contained zero records. No business records were submitted to shared GRC during verification.

## Actual browser and API evidence

- Chromium used the frontend on 8090 with the shared service on 8001. All seven indexed documents answered the authenticated obligations GET. Anonymous access was refused with 401. All seven returned zero matches, confirmed by running the same extractor over the stored chunks. The summaries use imperative wording while the rule requires an explicit modal such as “must” or “shall”. [Shared empty result](obligations.png) demonstrates route availability and empty-state handling. It does not establish completeness for imperative clauses.
- For a positive test, Chromium submitted a synthetic PDF to a disposable instance of the same built image on port 18104. The instance used fresh credentials, SQLite, Chroma, hashing embeddings and no LLM. Upload returned 202 and indexing completed. Four obligations rendered with Article 1 or 2 and page 1 citations. The container was stopped. [Positive GUI](isolated-obligations.png) · [Structured output](positive.json)
- [Shared governance GUI](governance.png) rendered autonomy_privilege_limits, data_minimisation and privacy_compliance. All four existing models retained migration defaults of an empty list, empty text and an empty list respectively. No governance claims were invented. Model owners still need to supply reviewed values.
- The asset registry rendered 16 rows and the risk register two. Browser logout returned 204 and the revoked token received 401. An initial login request timed out without creating a session. A subsequent test initially expected positive baseline matches and was corrected after verifying the source text. The completed check recorded zero page exceptions, eight console errors and an aborted health request. A clean browser without a Red service credential received 401 on Red service and run reads. The configured service-authenticated reads returned 200 for three runs and four service entries. No live Red campaign was started.
- Red and Blue each used their existing service credentials from inside their running containers to retrieve 16 asset profiles and the active exercise over the GRC network. Blue returned HTTP 200 with zero alerts and incidents in its current live view. The shared GRC database still contains its one historical incident and revision. No new telemetry or end-to-end submission was generated in this upgrade check.

[Browser status summary](browser.json) · [Service checks](integration.json)

## Post-upgrade regressions

| Scope | Passed | Other results |
|---|---:|---|
| Full GRC suite on the deployed image, offline | 240 | 19 warnings |
| Red contracts, GRC API clients and run API | 552 | — |
| Blue contracts, API and service integration | 23 | 1 warning |
| Frontend Vitest | 129 | 21 files |

**944 passed, zero failed, zero skipped** in this regression selection. [Captured test summaries](regression.txt). These tests overlap the earlier full-system pass. Counts should not be added to that run.

The shared deployment blocker is closed. Overall platform acceptance remains subject to the other gaps in the [parent report](../README.md).
