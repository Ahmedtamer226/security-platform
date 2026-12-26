# GRC API integration guide (for Red and Blue)

Base URL: `http://grc:8000` inside Compose (`GRC_BASE_URL`), `http://127.0.0.1:8001` from
the host. Every call except `/health` needs `X-Service-Token`. Full schemas: `/docs`.

## Who may call what

| Endpoint | Red | Blue | Admin token |
|---|---|---|---|
| `GET /api/v1/assets/profile[?asset_id=]` (API-01) | ✓ | ✓ | ✓ |
| `GET /api/v1/exercises/active` | ✓ | ✓ | ✓ |
| `POST /api/v1/exercises`, `POST /api/v1/exercises/{id}/end` | – | – | ✓ |
| `POST /api/v1/findings` (API-03) | ✓ | – | – |
| `GET /api/v1/findings`, `GET /api/v1/findings/{id}` (API-03R) | – | ✓ | – |
| `POST /api/v1/incidents` (API-04) | – | ✓ | – |

Anything else returns **403**. A missing or wrong token returns **401**.

## Start of a run

1. Call `GET /api/v1/exercises/active`. **404 means no exercise is running: Red must not
   send lab traffic.**
2. Use its `exercise_run_id` in every lab request header (`X-Exercise-Run-ID`), finding
   and incident.
3. Read assets with API-01. Asset IDs in `shared/fixtures/grc/assets.json` are stable;
   Red and Blue fixtures should reference those IDs (e.g. `juice-shop.lab` =
   `d8162aaf-6c70-42ed-8e96-7ffa40104d0e`).

## API-03 findings (Red)

Send the Finding v1.0 object exactly as in Standards §6.1 with `schema_version: "1.0"`.
GRC additionally checks:

- `cvss_score` must equal the **CVSS 3.1 base score of `cvss_vector`** (computed by GRC).
- `poc.*_id`, `poc.vulnerability.*` and `evidence` must equal the top-level values.
- `poc.replay.status` must be `verified` (else 422 `not_verified`).
- `Authorization`, `Cookie`, `X-Api-Key` headers in PoC steps may contain only
  `{{sN.name}}` placeholders; each placeholder's step must be in `depends_on` and
  `extract` that name.
- SARIF: `version` 2.1.0, one run with `tool.driver.name`, one result whose `ruleId`
  equals `cwe` and which has `message.text`.
- Unknown fields → 422. Optional fields must be present as `null`.

| Result | Status | Body |
|---|---|---|
| Accepted | 201 | `{finding_id, exercise_run_id, status: "accepted", inherent_risk_updated: true}` |
| Same `finding_id` again | 409 | error `duplicate` + `record` (stored summary); risk not changed |
| Unknown asset / exercise | 404 | error `not_found`, `field` `/asset_id` or `/exercise_run_id` |
| Exercise ended | 422 | error `exercise_ended` |
| `verified` not `true` | 422 | error `not_verified`, field `/verified` |
| Schema / cross-field failure | 422 | error `schema_invalid`, `field` = JSON Pointer |
| Body is not JSON | 400 | error `bad_json` |

## API-03R findings read (Blue)

`GET /api/v1/findings?exercise_run_id=&asset_id=&since=&limit=` → `{items, next_since,
count}`, oldest first, default limit 100, max 500, items without SARIF but with
`received_at`. Pass `next_since` back as `since` to get only newer findings (exclusive).
`GET /api/v1/findings/{finding_id}` includes `sarif` and the stored `poc` unchanged.

## API-04 incidents (Blue)

Send the full Incident v1.0 object every time state changes, with `revision` + 1.

| Situation | Status | `status` field |
|---|---|---|
| First receipt | 201 | `accepted` |
| Higher revision | 200 | `updated` |
| Same revision | 409 | error `duplicate` + `record` |
| Lower revision | 409 | error `stale_revision` + `record` |
| Unknown asset / exercise | 404 | |
| Schema failure | 422 | |

Rules GRC enforces:
- `mttd_sec = detected_at − attack_started_at`, `mttc_sec = contained_at − detected_at`,
  `mttr_sec = resolved_at − detected_at`, each within 1 s, or `null`.
- `executed` containment on a **tier 1–2** asset needs `approved_by`.
- `related_finding_ids` must be findings on the same asset and exercise;
  `poc_retests[].poc_id` must match the stored finding's PoC; `patched` needs
  `control_check: "passed"`.
- Residual risk drops **once**, on the first revision whose `containment_status` is
  `executed` (`residual_risk_updated: true` in that response only).
- Revisions are accepted after the exercise ends.

## Timeouts and retries (caller side)

500 ms for API-01 and exercise reads; 5 s for POSTs and API-03R. Retry twice (after 1 s,
then 3 s), then queue locally and resend on the next start and on each periodic sync.
A 429 is queued too and waits for `Retry-After`. Any other refusal except 409 (older
contract, expired token, unknown exercise, invalid payload) is not retried: Blue keeps it in
`outbox.dead.jsonl` in its state directory with status, reason and time. After fixing the
cause, run `python -m blue_team requeue` in the Blue container. Only the newest revision per
incident is resent, and duplicates return 409 and never change risk twice.

## Deploying this release (GRC first, then Blue)

The Incident contract gained `containment_status: "simulated"`, `alert_explanations` and
`recommendation_reason`. The schema forbids unknown fields, so an older GRC answers 422 to
a newer Blue. Blue keeps refused incidents in its dead-letter file; they do not reach GRC
until it is upgraded and `python -m blue_team requeue` is run.

1. Back up the GRC database (`/data/grc.db`; stop GRC or use `sqlite3 .backup`).
2. Rebuild and start GRC. The container runs `alembic upgrade head`; migration
   `0004_ai_governance` adds three `ai_models` columns with empty defaults.
3. Check `GET /health`, then rebuild and start Blue, the frontend and Red.

Settings to check: `BLUE_CORS_ORIGINS` (console origins), `BLUE_ANALYST_TOKEN` (standalone
Blue now needs it for reading incidents, alerts and containment, not only for changes), and
`GRC_BASE_URL` for Red (integrated mode verifies who starts a run). A Blue model saved by
an earlier version is retrained on first start. A database seeded before this release keeps
its old asset registry and AI model entries; seeding never overwrites existing rows.

### Rolling back

Roll back Blue first, then GRC. An older GRC image cannot start on an upgraded database
(its `alembic upgrade head` does not know revision `0004_ai_governance`), so downgrade with
the **new** image before switching back:

1. Back up the database.
2. With the new image: `alembic downgrade 0003_phases_4_6`. It refuses while any of the
   three columns holds data; to remove them anyway set `GRC_ALLOW_DESTRUCTIVE_DOWNGRADE=1`.
3. Start the older image.

To recover, restore the backup, or upgrade again and copy the three columns back from it.
