# Isolated GRC persistence evidence — M02-04 (2026-12-26)

Isolated stack (not the shared `secplat-*` stack; never touched it):

- Image `secplat-iso-grc:test`, built from the current working tree (`grc/Dockerfile`).
- Container `secplat-iso-grc`, network `secplat-iso-net`, volumes
  `secplat-iso-grc-data` + `secplat-iso-grc-uploads` — all newly created for this pass,
  none of them a `secplat_*` resource.
  Published on `127.0.0.1:18001` only (the shared stack's GRC stays on `18001`→ no,
  on `8001`; the isolated one uses `18001`, never colliding).
- `GRC_AUTO_CREATE_SCHEMA=false`; the image's own `CMD` ran `alembic upgrade head`
  (`0001_phase1` → `0002_phase3` → `0003_phases_4_6` → `0004_ai_governance`) on a brand
  new, empty SQLite file before `uvicorn` started — confirmed by the container's startup
  log, not assumed.
- Three fresh, disposable `X-Service-Token` values (64 lowercase hex chars each),
  generated for this container only; distinct from the real `.env`'s tokens.
- Standalone mode auto-created its own exercise, `66f67171-8704-4437-9b92-de4f9b4715af`
  — labelled **"Standalone fixture exercise"** — and seeded 15 fixture assets (including
  `20f097a1-a932-4db0-bec8-013c9754f57c`, the real target asset) and 4 AI models.
  The real project's active exercise (`2ac0ce87-...`) was never referenced by this
  container at all — it has no network path to the shared stack's database.

## Submission (real API, real contract, real auth)

```
POST http://127.0.0.1:18001/api/v1/findings
X-Service-Token: <isolated-test-only token, 64 hex chars, not the real one>
Content-Type: application/json
<the reconstructed Finding+SARIF from the real archived evidence, exercise_run_id
 rebound to 66f67171 (the isolated exercise), canary redacted in the copy stored here>

-> HTTP 201
{"finding_id":"45fbc983-57ba-4d40-a397-d3fcb9cc1a52",
 "exercise_run_id":"66f67171-8704-4437-9b92-de4f9b4715af",
 "status":"accepted","inherent_risk_updated":true}
```

## Persistence, read back from the actual SQLite file (not the API)

```
docker exec secplat-iso-grc python3 -c "... sqlite3.connect('/data/grc.db') ..."
-> findings row: ('45fbc983-57ba-4d40-a397-d3fcb9cc1a52',
                   '66f67171-8704-4437-9b92-de4f9b4715af',
                   '20f097a1-a932-4db0-bec8-013c9754f57c',
                   'CWE-1427', 'high', 'open')
-> total findings in the isolated db: 1
```

Table counts after submission (fresh seed had 15 assets / 1 exercise / 0 findings /
0 risk_items / 0 incidents / 1 user):

| table | count |
|---|---|
| assets | 15 (unchanged) |
| exercises | 1 (unchanged) |
| findings | **1** (our submission, nothing else) |
| risk_items | **1** (created by this submission's inherent-risk calculation) |
| incidents | 0 (unchanged — no Blue activity) |
| users | 1 (unchanged) |

## Audit event, read from `audit_events` directly

```
('d3989c76-3fae-4b97-b591-67d3f79d69fb', '2026-12-26 10:38:19.010116', 'service:red',
 'red_service', 'finding.submitted', 'finding', '45fbc983-57ba-4d40-a397-d3fcb9cc1a52',
 'success', '66f67171-8704-4437-9b92-de4f9b4715af',
 '37f1f3b8-da86-4e9f-be0d-bbed644a188a',
 '{"asset_id": "20f097a1-...", "cwe": "CWE-1427", "cvss_score": 7.5,
   "severity": "high", "risk_id": "d81bb304-...", "inherent_score": 20}')
```

## Deduplication, verified live (safe here: a disposable throwaway database)

The identical Finding was resubmitted once, on purpose, to prove the dedup path —
something that could not be safely tried against the shared database but is harmless
in a container torn down immediately after:

```
-> HTTP 409
{"error":{"code":"duplicate","message":"finding_id was already accepted; risk not
 changed again","field":"/finding_id"},
 "record":{"finding_id":"45fbc983-...","status":"duplicate",
           "inherent_risk_updated":false, ...}}
```

`findings` count after the duplicate attempt: still **1**. No second row, no second
risk recalculation.

## Red GUI — BLOCKED, architectural, not a safety stop

Inspected `frontend/src/workspaces/red/pages/FindingsPage.tsx`,
`frontend/src/workspaces/red/useRedHistory.ts` and `frontend/src/api/hooks.ts`
(`useRedFindingsByRun`): the Red workspace's Findings page is driven entirely by
**Red's own run records** (`api.red.findings(run_id)`, reading a specific campaign
run's own locally-stored result, e.g. the `red-runs` volume), never by a direct query
against GRC's finding store. There is no other findings-browser page in the frontend
that reads GRC's `/api/v1/findings` for display.

This submission went straight from a reconstruction script to GRC's API (exactly as
the mission's own earlier guidance preferred, to avoid repeating a live attack) with
no Red campaign run behind it, so there is no `run_id` for the Red GUI to display.
Making it visible there would require either (a) a brand-new Red campaign run against
the isolated stack — new orchestration, and the kind of thing this pass was told to
avoid unless an essential requirement cannot be verified otherwise — or (b) the
frontend querying GRC directly for an arbitrary finding, which the current
architecture simply does not do anywhere. Neither is a safe, in-scope change to make
here.

**Verdict for this item: BLOCKED — architectural (the Red GUI's Findings view is
scoped to a campaign run, not to GRC's finding store), not a safety or isolation
failure.**

## Teardown

```
docker rm -f secplat-iso-grc
docker network rm secplat-iso-net
docker volume rm secplat-iso-grc-data secplat-iso-grc-uploads
docker rmi secplat-iso-grc:test
```

All isolated resources removed; the shared `secplat-*` containers/volumes/networks
were never referenced by any command in this section and were independently confirmed
unchanged (same container IDs/StartedAt, see the main report).
