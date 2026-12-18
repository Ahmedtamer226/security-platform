# Red Team — integration guide

How the Red module (CNC 418) plugs into the rest of the platform — GRC (419, Hamo)
and Blue (411, Youssef) — and what is already done versus what waits on a teammate or a
shared decision. Red is built to run **standalone** today; the only things deferred are
the ones that genuinely need another running service, a shared lab, or a merge to `main`.

Sources of truth: the official SRS and the approved Shared Technical Standards (STD). This
file records how Red consumes and produces the shared contracts; it does not change them.

---

## 1. Standalone status — live vs mocked, per piece of work

Red runs end to end on this machine with no teammate. "Live" below means it opens real
connections or runs real processes; "mocked/offline" means it runs against a synthetic
target or an in-process mock (no socket) — by design, not for lack of a counterpart.

| Area | What runs | Live or mocked |
|---|---|---|
| Recon (M02) | `python -m red_team.recon` crawls a target through the scope guard | **Live** against the Red-only Docker lab (`red/lab`) |
| Attack engines (M02–M04) | hypotheses → R1 verify-then-promote gate → verified PoCs | **Offline by default; live against `red/lab` behind `--live`** — the opt-in is port-pinned to the lab and goes through the scope guard unchanged (see §5) |
| Out-of-band verification | SSRF confirmed by a callback to the lab OOB listener | **Live** against `red/lab` (`/fetch` → `oob-listener.lab`, recorded at `/__hits`) |
| Finding + SARIF (M04-04) | `build_finding` turns a verified PoC into a Finding v1.0 with an embedded SARIF log | Offline; schema is the shared contract (§3) |
| GRC client (API-01/02/03, EX-01) | asset read, active-exercise read, finding POST, correlation headers | Offline against an in-process mock GRC; **live-ready** — point it at a running GRC (§2) |
| Campaign (`python -m red_team`) | the whole chain for every recon'd asset → POST to GRC | Offline engines + mock GRC; standalone queues findings, integrated posts them |
| Advisory LLM planner (A-03) | reorders the verified hypotheses; deterministic fallback | **Live-capable** on local Ollama (`qwen2.5:3b`); falls back deterministically when absent |
| Operator audit log (M01-06) | one scrubbed JSON line per operator action | Live (writes to disk); no secrets or tokens |
| Health (`GET /health`) | `{status, service, version, mode}`, no token | Live; the lab Compose can poll it |

"Deferred" is only: a live GRC/Blue service, the shared team lab, and merging to `main`.
Scope is not reduced.

---

## 2. What Red needs FROM GRC (419, Hamo), and how to connect it

Red is a client of GRC over four HTTP contracts (STD s.4). All requests carry the service
token header `X-Service-Token`; responses are strict JSON, capped at 1 MiB.

| Contract | Method & path | Red's use | Timeout / retries |
|---|---|---|---|
| API-01 | `GET /api/v1/assets/profile` | the assets to attack (asset_id, hostname, ip_or_url, tier, …) | 0.5 s; retried at 1 s, 3 s |
| EX-01 | `GET /api/v1/exercises/active` | the one active exercise; its `exercise_run_id` stamps every Finding and header | 0.5 s; retried (404 → no active exercise, not retried) |
| API-02 | request headers on every call | `X-Exercise-Run-ID` (UUID v4), `X-Attack-Stage` (`recon`\|`exploit`\|`chain`\|`verify`) | n/a |
| API-03 | `POST /api/v1/findings` | submit a Finding v1.0 + SARIF; 201 accepted / 200 duplicate / 4xx rejected | 5 s; retried at 1 s, 3 s; unavailable → queued |

**To run Red against a live GRC** (integrated mode):

```bash
export MODE=integrated
export GRC_BASE_URL=http://<grc-host>:<port>     # must NOT be a lab host (the client refuses)
export RED_SERVICE_TOKEN=<the service token>     # sent only as X-Service-Token, never logged
python -m red_team.recon --scope config/scope.yaml --output recon-out
python -m red_team           --scope config/scope.yaml --recon-dir recon-out --output campaign-out
```

Standalone mode reads the same shapes from fixtures instead: `MODE=standalone`,
`FIXTURES_DIR=<dir>` (holding `grc/assets.json`), `EXERCISE_RUN_ID=66f67171-8704-4437-9b92-de4f9b4715af`.

A mock GRC that Hamo (or a test) can stand up only needs to answer EX-01 with one active
exercise and accept API-03 POSTs (201 with `{finding_id, exercise_run_id, status:"accepted"}`).

---

## 3. What Red produces FOR GRC — the Finding + SARIF payload

API-03's body is a **Finding v1.0** (the shared contract, `models/finding.py`) with an
embedded SARIF 2.1.0 log. Hamo's GRC workspace receives exactly this shape:

- identity: `finding_id`, `asset_id`, `exercise_run_id` (all UUID v4);
- the vulnerability: CWE, severity/CVSS, title, description, affected endpoint;
- evidence: a single typed `PocReplay` — **only ever a gate-verified replay** (ADR-003), never a
  model-constructed or unverified one;
- a SARIF run so GRC (and any SARIF viewer) can render the result with its rule and location.

Anti-hallucination guarantee (unchanged, and load-bearing for GRC's trust in the data):
**only PoCs that pass the R1 verification gate become findings.** Weaknesses that Red is
confident about but cannot verify to the v1.0 evidence bar — error-based SQLi, open CORS,
clickjacking, boolean-blind SQLi, session fixation — are collected and reported as
"confirmed, pending ADR-005" but are **never** exported as Findings (see §5, ADR-005).

What Hamo's workspace needs from Red, concretely:
- accept the Finding v1.0 + SARIF body above on API-03 and return the documented codes;
- treat the `X-Service-Token` as Red's identity; treat `exercise_run_id` as the join key;
- the **operator audit log** (`orchestrator/audit.py`, M01-06) is Red-side and already
  scrubs secrets — if GRC wants an operator trail, Red can ship these JSON lines (who, what,
  when, `exercise_run_id`, result), but they are Red-owned and contain no tokens or payloads.

---

## 4. What Red offers Blue (411, Youssef) — PoC replay

Blue wants to replay a Red PoC to confirm a detection fired. The replay core is being
prototyped **inside `red/`** first (a self-contained, contract-only module Blue could later
import), rather than written straight into `shared/`:

- `shared/poc_replay/` is Red-owned in the plan but does **not exist yet**; nothing is
  written there without showing the exact contract first (it is a shared surface).
- The prototype exposes only the typed `PocReplay` contract and a deterministic replay step —
  no offensive engine internals — so Blue gets reproducibility without Red's attack logic.

Status: **prototype pending** (tracked below). Until then, Blue can consume the `PocReplay`
embedded in each Finding (§3), which is the same contract.

---

## 5. Open blockers and shared decisions

| # | Blocker | Owner / needs | Impact if unresolved |
|---|---|---|---|
| 1 | ~~**Live engine transport**~~ — **done (opt-in)** | approved for `red/lab` only | the engines now run live behind `--live` / `red_team.live_runner`, port-pinned to the lab through the scope guard; off by default (no flag → offline on `MockTransport`). The anti-hallucination gate is unchanged: only a replay observed `vulnerable` is promoted. |
| 2 | **ADR-005** (evidence extensions) | team ADR sign-off | error-SQLi, CORS, clickjacking, boolean-SQLi, session fixation stay "confirmed, pending ADR-005" and are not exported as Findings |
| 3 | **`shared/poc_replay/`** | show the contract, then approval to touch `shared/` | the replay core lives in `red/` as a prototype; Blue imports the `PocReplay` contract meanwhile |
| 4 | **Playwright pin** in `requirements.lock` | regenerate the lock with `--extra=browser` | reproducible browser (DOM-execution) verification across machines |
| 5 | **Shared team lab** | all three modules | Red's own Docker lab (`red/lab`) stands in for live recon/OOB until the shared lab exists |
| 6 | **Merge to `main`** | all three modules green | Red stays on `red/*` branches; no merge into `main` yet |

---

## 6. Run modes and environment (STD s.8)

`MODE` is required, no default:

- **standalone** — `FIXTURES_DIR` (+ `grc/assets.json`), `EXERCISE_RUN_ID` (the fixture UUID).
  Reads assets/exercise from fixtures; the campaign queues findings (no GRC to post to).
- **integrated** — `GRC_BASE_URL`, `RED_SERVICE_TOKEN`. Reads assets/exercise from GRC (API-01,
  EX-01); the campaign posts findings (API-03) and queues on an unavailable GRC.

`LOG_LEVEL` (default `INFO`). Logs never print target URLs, tokens or payloads.

See `red/lab/README.md` for the one-command Docker lab and a worked live recon run.
