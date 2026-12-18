# Red Team service (CNC 418)

Owner: Ahmed Tamer. Modules: **M02** Autonomous Reconnaissance & Multi-Domain
Offensive Engine, **M03** Stateful Attack-Chain Orchestration, **M04**
Verification, Sandboxing & SARIF Reporting.

> **Safety boundary.** Every outbound request goes through `red_team.scope`
> (M04-01). Only `127.0.0.1`, `localhost`, and the isolated Docker lab subnet are
> reachable. Public, cloud-metadata and university addresses are refused before a
> socket opens.

## Status

| Milestone | Scope | State |
|---|---|---|
| 1 | Module skeleton, M04-01 scope guard, ASM + PoC schemas and models, fixtures, tests | **done** |
| 2+ | Recon/ASM builder (M02-01), verification engine (M04-02/03), PoC replay, engines, chaining, SARIF export | not started |

Details: [`docs/red/milestone-1.md`](../docs/red/milestone-1.md).

## Layout

```
red/
├── config/scope.yaml          # M04-01 allowlist (human-approved entries only)
├── src/red_team/
│   ├── scope/                 # M04-01 scope guard  [implemented]
│   │   ├── config.py          #   hard-coded safety floor + YAML allowlist model
│   │   ├── resolver.py        #   DNS resolution (system / static-for-tests)
│   │   ├── guard.py           #   ScopeGuard.check(url) - the single decision point
│   │   ├── transport.py       #   httpx transport: URL check per hop + pinned inner transport
│   │   ├── pinned_backend.py  #   connect-time vetting: sockets open only to vetted IPs
│   │   └── errors.py          #   exceptions + URL redaction for logs/messages
│   ├── models/                # contract models  [implemented]
│   │   ├── common.py          #   UTC/UUID/ID conventions, strict types
│   │   ├── asm.py             #   Attack Surface Map
│   │   └── poc.py             #   PoC Replay v1.0 (+ Red-internal PocCandidate)
│   ├── recon/                 # M02-01           [placeholder]
│   ├── orchestrator/          # M03-01..04       [placeholder]
│   ├── engines/               # M02-02..05       [placeholder]
│   ├── verification/          # M04-02/03        [placeholder]
│   └── reporting/             # M04-04           [placeholder]
└── tests/
    ├── conftest.py            # fixtures + autouse network kill-switch
    ├── unit/                  # scope guard, config, transport, models
    └── contract/              # JSON Schema <-> Pydantic parity
```

Shared contracts and fixtures live outside this folder so Blue and GRC can use them:

```
shared/contracts/schemas/attack_surface_map.schema.json
shared/contracts/schemas/poc_replay.schema.json
shared/fixtures/red/{asm_sample, poc_reflected_xss, poc_chain_idor,
                     scope_dns_table}.json
```

The PoC contract is v1.0 (Shared Technical Standards s.6.2; ADR-003). Red-internal fixtures
that must never cross a service boundary, such as the unverified candidate
(`PocCandidate`), live in `tests/fixtures/`.

## Setup and tests (local only)

```powershell
cd red
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
.venv\Scripts\python -m pytest              # all tests
.venv\Scripts\python -m pytest -m contract  # schema parity only
.venv\Scripts\python -m pytest --cov=red_team --cov-report=term-missing
.venv\Scripts\python -m ruff check src tests
```

The team standard is Python 3.11 (plan p.3). A side-by-side `.venv311` with the same
package versions is used to verify that (it is git-ignored locally):

```powershell
.venv311\Scripts\python -m pytest -q
```

Tests never touch the network: `tests/conftest.py` disables real sockets and DNS for
every test, and DNS answers come from `shared/fixtures/red/scope_dns_table.json`.

## Running the live lab demo

The offline suite above needs only `.[dev]`. The live lab attack (`lab/live_attack.py`)
additionally verifies reflected XSS in a real headless browser, which is the optional,
heavy `browser` extra plus a one-time Chromium download (the browser binary is not a pip
package, so it is not captured by `requirements.lock`):

```powershell
.venv\Scripts\python -m pip install -e ".[dev,browser]"
.venv\Scripts\python -m playwright install chromium
```

Then bring the Red-only lab up and run the one command (details in `lab/README.md`):

```powershell
cd lab; docker compose up --build -d; cd ..
.venv\Scripts\python lab\live_attack.py
```

The advisory LLM planner (A-03) is optional: with no reachable model it plans
deterministically, so the demo does not need Ollama.

## Using the scope guard

```python
from red_team.scope import (
    AttackStage, CorrelationContext, ScopeGuard, build_scoped_client, load_scope_config,
)

guard = ScopeGuard(load_scope_config("config/scope.yaml"))

guard.check("http://juice-shop.lab:3000/").allowed      # True (resolves into 172.20/16)
guard.check("http://8.8.8.8/").reason                   # ScopeReason.IP_HARD_DENIED
guard.check_redirect(current_url, response.headers["Location"])

# exercise_run_id is delivered from outside (run config / GRC / standalone fixture).
ctx = CorrelationContext(exercise_run_id, AttackStage.RECON)
with build_scoped_client(guard, correlation=ctx, follow_redirects=True) as client:
    ...   # every request and redirect hop: scope-checked, tagged, then pinned
    ctx.set_stage(AttackStage.VERIFY)   # later requests carry the new stage
```

Rules for HTTP clients in the Red service:

* Build clients **only** with `build_scoped_client()`. It refuses `transport`, `mounts`,
  `proxy` and `trust_env` overrides.
* The default inner transport pins each connection to the IPs vetted at connect time,
  which closes the DNS rebinding / TOCTOU gap (ADR-001, decision 7). `inner=` accepts only
  a `PinnedHTTPTransport` or an `httpx.MockTransport` (tests); anything else raises
  `ValueError`.
* **API-02 correlation (SRS M01-03).** `correlation=` is required, so no client can be
  built untagged. The transport overwrites `X-Exercise-Run-ID` and `X-Attack-Stage` on
  every request and redirect hop, replacing anything the caller set. An invalid ID (not
  a canonical lower-case UUID v4) or stage (not `recon|exploit|chain|verify`) raises
  `CorrelationError` before any socket opens. `build_async_scoped_client()` behaves the
  same.
* Scope errors are safe to log: messages carry only `scheme://host/path`. The full URL is
  still available as `err.decision.url`, so do not log that field.
