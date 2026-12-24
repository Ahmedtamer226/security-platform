# Integrating GRC with Red and Blue

Status as of 2026-12-24. GRC: Phases 1–6, 217 tests passing, plus the Red contract tests below. Red: Ahmed's `security-platform` main branch. Blue: not in the repo yet.

## 1. Repository layout after the merge
Nothing overlaps; each person owns their own folders (Shared Technical Standards §11):

| Path | Owner | Approval to change |
|---|---|---|
| `red/`, `docs/red/` | Ahmed | Ahmed |
| `grc/`, `docs/grc/`, `shared/fixtures/grc/` | Hamo | Hamo |
| `blue/`, `docs/blue/` (to come) | Youssef | Youssef |
| `shared/contracts/`, `docs/adr/` | all three | all three |
| root `docker-compose.yml`, `.env.example`, `.github/`, `.gitignore` | all three | all three |

`.gitignore` was merged: Ahmed's file is kept as is, and the GRC lines (`*.db`, `grc/data/`, `grc/uploads/`, `.pytest-tmp/` …) are appended.

## 2. Red ⇄ GRC contracts: checked, not assumed
| Contract | Red side | GRC side | Result |
|---|---|---|---|
| API-01 `GET /api/v1/assets/profile` | closed model, exactly 7 fields | returns exactly those 7 fields | match |
| EX-01 `GET /api/v1/exercises/active` | needs `exercise_run_id` (UUID v4) and `status: "active"` | returns both | match |
| API-02 headers | sends `X-Exercise-Run-ID`, `X-Attack-Stage` | read for correlation | match |
| API-03 `POST /api/v1/findings` | 201 = accepted, 409 = duplicate (terminal), 4xx = rejected, 5xx/timeout = retry | 201 / 409 / 422 / 401 / 403 | match |
| Finding v1.0 body | `shared/contracts/schemas/finding.schema.json` (ADR-004) | `grc/app/schemas/finding.py` + `validation.py` | match after the fixes below |
| Token | `X-Service-Token`, refuses to send it to a lab host | `hmac.compare_digest`, never logged | match |

`grc/tests/test_contract_red.py` checks this in both directions on every CI run. Red's published finding (`shared/fixtures/red/findings_sample.json`) must pass GRC's validation, and the findings GRC's tests send must pass Red's JSON Schema.

### Changes made in GRC to match Ahmed's contract
1. `chain_steps[].mitre_attack_id` may be `null` (always present, null when empty: ADR-004). Before this change, GRC rejected Red's real sample finding on exactly this field.
2. GRC now enforces `poc.replay.verified_at ≤ poc.created_at ≤ detected_at` (422 on `/detected_at`).
3. GRC now enforces that chain steps are unique and follow the PoC step order.
4. GRC's test factory now produces contract-exact findings (`expected.json_path` and `body_contains` present, `extract` an object, SARIF without `$schema`, tool version `x.y.z`).

## 3. Decisions the team still has to make
| # | Item | Proposal |
|---|---|---|
| 1 | `flask-lab.lab` port: GRC asset registry says `:5000`, Red's lab `vulnapp` listens on `:8099` | agree one port in the shared lab; update whichever side differs |
| 2 | Juice Shop (`juice-shop.lab:3000`) is in the GRC registry but not in Red's lab compose | add it to the shared lab (`lab-backend`, behind `lab-proxy`, Standards §8) |
| 3 | Root `docker-compose.yml` has only `grc`, `ollama` and `core` | add the `lab` (internal, 172.20.0.0/16) and `lab-backend` (internal, 172.22.0.0/24) networks, plus Red and Blue services. Needs all three approvals |
| 4 | `red/lab/docker-compose.yml` also uses 172.20.0.0/16 | don't run it at the same time as the shared stack, or move it to another subnet |
| 5 | `shared/contracts/` is still "proposed" (ADR-002/004) | approve it in the `/shared/` PR; GRC already enforces it |
| 6 | ADR-005 evidence extensions | when approved, GRC has to accept the new evidence types (small change in `schemas/finding.py`) |
| 7 | Lock files were generated on Python 3.12; CI uses 3.11 | regenerate them on 3.11 (or move CI to 3.12) |
| 8 | Earlier GRC open points (MTTR base, 409 body format, SLA targets, PDPL deadline …) | see `docs/grc/phases-4-6-report.md` |

## 4. How to get the code into the shared repo
Claude has no write access to `Ahmedtamer226/security-platform`, so Hamo pushes from his own machine. Hamo needs to be a collaborator on the repo (Ahmed adds him under *Settings → Collaborators*), or he can fork it and open a PR from the fork.

Two pull requests, because they need different approvals:

**PR 1 – GRC only (Hamo's folders)**: `grc/`, `docs/grc/`, `shared/fixtures/grc/`
**PR 2 – shared files (all three approve)**: root `docker-compose.yml`, `.env.example`, `.github/workflows/grc-ci.yml`, the `.gitignore` merge

```powershell
cd D:\
git clone https://github.com/Ahmedtamer226/security-platform.git
cd security-platform

# PR 1
git checkout -b grc/phases-1-6
# copy grc\, docs\grc\, shared\fixtures\grc\ from the merged zip into this folder
git add grc docs/grc shared/fixtures/grc
git commit -m "GRC: phases 1-6 (asset registry, risk engine, RAG, compliance, treatment, BCM)"
git push -u origin grc/phases-1-6
# open a PR grc/phases-1-6 -> main on GitHub, reviewers: Ahmed, Youssef

# PR 2 (from main again)
git checkout main
git checkout -b shared/compose-env-ci
# copy docker-compose.yml, .env.example, .github\, .gitignore from the merged zip
git add docker-compose.yml .env.example .github .gitignore
git commit -m "Shared: root compose (grc, ollama, core), .env.example, GRC CI, gitignore merge"
git push -u origin shared/compose-env-ci
```
Before every push, check that `git status` lists no `.env`, `*.db` or `uploads/` files. The `.gitignore` already excludes them.

## 5. Run Red against GRC on one machine (before Docker)
Red refuses a GRC address that is a lab host (`localhost`, `127.0.0.1`), so it never sends its token to an attack target. On Windows, every `127.x.x.x` address is local, so run GRC on `127.0.0.2`. It's still local-only and outside Red's scope. Confirm with Ahmed that this is fine for local testing; the guard is his.

```powershell
# Terminal 1 - GRC
cd D:\security-platform\grc
uvicorn app.main:app --env-file ..\.env --host 127.0.0.2 --port 8001

# Terminal 2 - Red (same RED_SERVICE_TOKEN as in GRC's .env)
cd D:\security-platform\red
$env:MODE = "integrated"
$env:GRC_BASE_URL = "http://127.0.0.2:8001"
$env:RED_SERVICE_TOKEN = "<same value as in .env>"
python -m red_team.recon --scope config/scope.yaml --output recon-out
python -m red_team --scope config/scope.yaml --recon-dir recon-out --output campaign-out
```
What to check afterwards:
- `GET /api/v1/findings` (Blue token) lists Red's findings.
- `GET /api/v1/risks` shows the inherent risk raised.
- `/api/v1/audit-events?action=finding.submitted` shows the submissions.

In Docker, `GRC_BASE_URL=http://grc:8000` on the `core` network, which is not in Red's scope.

## 6. What Blue (Youssef) needs from GRC
- API-01 and EX-01: same as Red, with the Blue token.
- API-03R `GET /api/v1/findings` (Blue token): Red's findings, including the `PocReplay` used to retest.
- API-04 `POST /api/v1/incidents`: an example body that GRC accepts is in `shared/fixtures/grc/examples/api04_incident_example.json`. Rules:
  - Send the full incident again with `revision + 1` on every change.
  - Residual risk drops once, on the first `executed` revision.
  - MTT values must match the timestamps within one second.
  - Tier 1–2 executed containment needs `approved_by`.
  - A `patched` retest needs `control_check: passed`.
- Ending an exercise generates the After-Action Review from Blue's incident timelines, so complete timestamps make a better AAR.
- When Blue's code lands, add `grc/tests/test_contract_blue.py` (same pattern as the Red one) against Blue's shared fixtures.
