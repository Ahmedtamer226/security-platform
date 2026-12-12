# Red Team — Milestone 1 implementation report

**Owner:** Ahmed Tamer (CNC 418) · **Date:** 2026-12-11 · **Status:** complete, not yet committed

**Sources of truth:** `docs/reference/CNC_418_411_419_Enterprise_SRS (1).pdf` (SRS),
`docs/reference/Capstone_Team_Plan_Final_v2.pdf` (team plan).

## 1. What was delivered

| # | Item | Where | Trace |
|---|---|---|---|
| 1 | Red module structure | `red/src/red_team/{scope,models,recon,orchestrator,engines,verification,reporting}` | Plan "Red Team architecture" |
| 2 | Python project | `red/pyproject.toml` (Python ≥ 3.11, pydantic 2, httpx, pyyaml; dev: pytest, jsonschema, ruff) | Plan "Shared stack" |
| 3 | M04-01 scope guard | `red/src/red_team/scope/`, `red/config/scope.yaml` | SRS M04-01 (P0), plan Step 0 + scope rules 1–7 |
| 4 | ASM + PoC JSON Schemas | `shared/contracts/schemas/` | Plan pp. 9–13, DEP-01 |
| 5 | Pydantic models | `red/src/red_team/models/` | Plan "Pydantic models … from the shared schemas" |
| 6 | Synthetic fixtures | `shared/fixtures/red/` | SRS A-01, A-04; plan "Mock fixtures" |
| 7 | Unit + contract tests | `red/tests/` | Plan "Red Team testing strategy", DoD "Scope + allowlist" |
| 8 | Docs | this file, `red/README.md`, `docs/adr/ADR-001`, `ADR-002` | Gate 3 ADRs |

Not in this milestone (deliberately): recon, attack engines, verification engine, PoC
replay engine, SARIF exporter, FastAPI service and `/health`, docker-compose, CI.

## 2. M04-01 scope guard

### 2.1 Decision pipeline

`ScopeGuard.check(url) -> ScopeDecision` is the single decision point the plan calls
`is_in_scope(url)`. It never raises on bad input and never opens a connection. The first
failing step wins, and every error path denies (fails closed).

```
URL ─► parse ─► scheme ∈ {http,https}? ─► host present? ─► no user:pass@ ?
          │
          ├─ IP literal ───────────────────────────────┐
          └─ DNS name ─► listed in allowed_hosts? ─► resolve ALL addresses
                                                      │
              for EVERY address: ◄────────────────────┘
                 in hard-coded deny floor?  ─► DENY (ip_hard_denied)
                 inside an allowed network? ─► else DENY (ip_not_in_allowed_network)
          ─► ALLOW (records resolved_ips)
```

Each denial has a stable `ScopeReason` code (`malformed_url`, `scheme_not_allowed`,
`missing_host`, `credentials_in_url`, `host_not_allowlisted`, `resolution_failed`,
`ip_hard_denied`, `ip_not_in_allowed_network`). Every decision is logged as
`scope_decision allowed=… reason=… host=… ips=… url=…`. The log omits the query string
because it may carry tokens.

### 2.2 Two layers: hard-coded floor + config allowlist

The SRS says *hard-coded* allowlist. The plan says the allowlist *lives in config, not
code*. Both are satisfied by splitting the two concerns:

* **Hard-coded floor** (`scope/config.py`, `ALWAYS_DENIED_NETWORKS` + `ip.is_global`):
  public internet, `169.254.0.0/16` (cloud metadata), `fd00:ec2::254`, `0.0.0.0/8`, CGNAT,
  multicast, reserved and broadcast. No config can admit these. This is checked twice:
  once when the config loads (an unsafe entry stops start-up) and again for every
  resolved IP.
* **Config allowlist** (`red/config/scope.yaml`): explicit hostnames and networks a human
  approved: `localhost`, `127.0.0.1/32`, `::1/128`, `172.20.0.0/16`, and the lab hostnames.
  No wildcards, ports or paths. Unknown keys are an error, so a typo cannot silently
  disable a setting.

> Note: Python's `ipaddress` reports `169.254.169.254` as `is_private == True`. Relying
> on `is_private` alone would admit the metadata endpoint. That is why the deny list is
> explicit, and a test pins this behaviour.

### 2.3 How each team-plan rule is implemented

| Plan rule | Implementation | Test(s) |
|---|---|---|
| 1. Explicit entries in config | `scope.yaml` + `ScopeConfig` (frozen, `extra=forbid`) | `test_scope_config.py` |
| 2. Scope only by human entry (or subnet, optional) | `admit_unlisted_hosts_in_allowed_networks` (default **false**) | `test_unlisted_host_*` |
| 3. Check the resolved IP, not the name | resolve, then check **every** address; IPv4-mapped IPv6 normalised | `test_rejects_hostname_resolving_outside_lab`, `test_any_bad_address_rejects_the_whole_name`, `test_dns_rebinding_between_checks` |
| 4. Public / university refused before the socket | the guard runs inside the httpx transport, before the inner transport | `test_out_of_scope_request_never_reaches_socket` |
| 5. Re-check every redirect | `check_redirect()`; and the transport is re-entered by httpx for every hop | `test_rejects_redirect_to_out_of_scope_host`, `test_redirect_off_scope_is_blocked_before_following` |
| 6. One function, no bypass | `build_scoped_client()` refuses `transport`/`mounts`/`proxy`/`trust_env` overrides; `trust_env=False` ignores proxy env vars | `test_scoped_client_refuses_bypass_options`, `test_scoped_client_ignores_proxy_env` |
| 7. Discovered targets not auto-tested | ASM `in_scope` is a **required** field (no default); strict host mode | `test_discovered_target_must_state_scope_explicitly` |
| Required tests (p.14) | 8.8.8.8 + public hostname; resolves-outside; off-scope redirect; 169.254.169.254; valid lab target | first block of `test_scope_guard.py` |

### 2.4 Bypass techniques covered by tests

`http://localhost@8.8.8.8/` (userinfo confusion), `2130706433` / `0x7f.0.0.1` / `0177.0.0.1`
/ `127.1` (non-canonical IPv4, treated as unlisted hostnames), `[::ffff:8.8.8.8]` and
`[::ffff:169.254.169.254]` (IPv4-mapped IPv6), `0.0.0.0`, `[::]`, `file://`, `gopher://`,
`javascript:`, protocol-relative `//host`, CRLF injection, invalid ports, split-horizon
DNS (one good and one bad A-record), DNS rebinding between two checks, resolver crashes,
and link-local IPv6 with a zone id.

### 2.5 DNS time-of-check / time-of-use: closed on 2026-12-12 (see section 7)

At Milestone 1 the guard resolved and checked, then the inner httpx transport resolved
*again* when it connected, so a rebinding DNS server could answer differently the second
time. This is now fixed by connect-time pinning (ADR-001 decision 7): the socket opens
only to the IPs vetted in the same resolution, and TLS keeps the hostname for SNI.
Playwright (M04-02) will use the same guard via request interception.

## 3. Contracts: Attack Surface Map and PoC Replay

### 3.1 Two artefacts, one contract

* `shared/contracts/schemas/*.schema.json` (JSON Schema 2020-12): the **frozen, language-
  neutral contract** Blue and GRC validate against. Cross-field rules that JSON Schema can
  express are included (`if/then`: `vulnerable`/`patched ⇒ control_check=passed`,
  `auth.required ⇒ login_step`, `json_path_value ⇒ json_path`, secret headers must be
  `{{sN.name}}` placeholders).
* `red/src/red_team/models/*.py` (Pydantic v2): what Red's code uses. It adds the rules
  JSON Schema cannot express (see 3.3).
* `tests/contract/test_schema_parity.py` keeps the two in sync. Every fixture must pass
  both, everything Red *emits* must pass the schema, and every deliberately broken document
  in the catalogue (17 ASM + 79 PoC as of PoC v1.0) must be rejected by both. See ADR-002 for why the models are hand-written rather than
  generated.

### 3.2 Shared conventions (`models/common.py`)

* Timestamps: UTC ISO 8601 with a literal `Z` (`+00:00` and other offsets are rejected).
* Shared IDs: canonical lower-case UUID v4. Local IDs: `ep-NNN`, `form-NNN`, `sN`.
* `extra="forbid"` everywhere: an unknown or misspelled field is an error (DEP-01).
* **Strict primitives:** Pydantic's default lax mode would turn `"6.1"` into `6.1` and
  `"true"` into `True`, but JSON Schema rejects those. The models use `StrictBool`,
  `StrictInt` and strict floats so both reject the same input.

### 3.3 PoC rules enforced in the model only

Updated for PoC v1.0 (section 8, ADR-003).

| Rule | Why it matters |
|---|---|
| `depends_on` may only reference *earlier* steps | the step graph is acyclic by construction; replay order is the list order |
| `{{sN.name}}` in a step must name a step in its `depends_on` that extracts `name`; in the control check, a step that extracts `name` | a replay can always resolve its placeholders |
| every assertion `step_id` and `auth.login_step` names an existing step | assertions and login always point at a real request |
| `replay.control_check == control_check.result` | one source of truth for the control outcome |
| `replay.verifier` must match `evidence.type` (`EVIDENCE_VERIFIER`) | evidence cannot be relabelled (e.g. `dom_execution` only from `playwright`); this is the base for the M04-03 anti-hallucination gate |
| `cvss_score` has one decimal place (A3) | the CVSS 3.1 format; `multipleOf: 0.1` is not used in the schema because binary floats make it unreliable |
| `is_exportable` ⇔ `replay.status == verified` | the hook M04-03 will use to guarantee 0% unverified exports |
| unverified candidates are `PocCandidate`, a sibling of `PocReplay` (both derive from `PocBase`) | a candidate is never accepted where a shared PoC is expected (A1) |

Secrets: `Authorization`, `Cookie`, `Proxy-Authorization`, `X-Api-Key` and `X-Auth-Token`
values may carry only `{{sN.name}}` placeholders, optionally after `Bearer`/`Basic`/`Token`
(A2; `REDACTED` is rejected). Header names are case-insensitive. A live-looking JWT or
cookie value fails validation, so a PoC object can never leak a session token into GRC or
SARIF.

## 4. Fixtures (all synthetic)

| File | Purpose |
|---|---|
| `asm_sample.json` | 5 endpoints covering all four `source` values, a form with CSRF, a JWT session |
| `poc_reflected_xss.json` | the plan's example PoC in v1.0 form, with a `control_check` |
| `poc_chain_idor.json` | 2-step chain: login → cross-account basket read (`{{s1.token}}` passed `s1 → s2`) |
| `red/tests/fixtures/poc_unverified_candidate.json` | Red-internal (A1): an LLM hypothesis that has not been verified; validated as `PocCandidate`, rejected by the shared schema, never exported |
| `scope_dns_table.json` | fake DNS answers. "Public" names use RFC 5737 documentation ranges, which are never routed |

Credentials in fixtures are synthetic lab accounts (`synthetic.alice@juice-shop.lab`). No
real PII, hosts or tokens (A-01).

## 5. Test results

Run on 2026-12-11, Windows 11, Python 3.12.10:

```
pytest -q                          -> 208 passed in 0.73s
pytest --cov=red_team              -> 98% line coverage (618 statements, 15 missed)
ruff check src tests               -> All checks passed!
ruff format --check src tests      -> 26 files already formatted
```

| Test file | What it covers |
|---|---|
| `unit/test_scope_guard.py` | required plan tests, DNS bypasses, URL-parsing tricks, redirects, logging, resolvers, network kill-switch meta-test |
| `unit/test_scope_config.py` | unsafe networks rejected at load, host-entry rules, malformed YAML, hard-floor table |
| `unit/test_scope_transport.py` | guard before the mock socket, redirect hops, bypass options refused, async transport |
| `unit/test_asm_model.py` | fixture parsing, lossless round trip, cross-field rules, strict types |
| `unit/test_poc_model.py` | model-only rules, secret placeholders, patched/inconclusive rule, format rules |
| `contract/test_schema_parity.py` | schemas valid; fixtures pass both; 17 ASM + 28 PoC broken docs rejected by both |

**The tests can catch real bugs.** Three deliberate mutations of `guard.py` were run
and then reverted. Each was caught: removing the hard floor (11 failures), checking only the
first resolved IP (1 failure), and skipping the host allowlist (6 failures).

**No network during tests.** `tests/conftest.py` patches `socket.connect`,
`create_connection` and `getaddrinfo` for every test. A meta-test asserts the patch is
active.

## 6. Open items for the team

* **Lab subnet.** `172.20.0.0/16` in `scope.yaml` must match the `ipam` subnet of the
  `internal: true` lab network when `docker-compose.yml` is written.
* **Schema freeze (DEP-01).** `poc_replay.schema.json` now follows the approved Shared
  Technical Standards v1.0 (section 8). Youssef (Blue, M07-04 replay) and Hamo (GRC, API-03)
  review it through the normal `/shared/` change process. Beyond the plan's example:
  `control_check` is a required top-level object; `replay.control_check` is `passed|failed`;
  `replay.verifier` is an enum tied to `evidence.type`.
* `findings_sample.json` / `findings_sample.sarif` (API-03 payloads) belong to the
  SARIF-export milestone.

## 7. Alignment update (2026-12-12)

The existing Red code was checked against the SRS, the team plan, and the proposed *Shared
Technical Standards v1*. That document is still pending sign-off by all three members, so
its [REC] items were **not** applied. Approved Red-only fixes:

| ID | Fix | Files |
|---|---|---|
| M1 | DNS TOCTOU closed. A pinned network backend vets the host at connect time and connects only to vetted IPs. Only pinned or mock inner transports are accepted. Built on public httpcore APIs, checked against httpx 0.29.0 / httpcore 1.0.9 | `scope/pinned_backend.py` (new), `scope/transport.py`, `scope/guard.py` (`vet_host`), `scope/__init__.py` |
| S1 | Scope error messages and `ScopeDecision` reprs no longer contain query strings or `user:password@` | `scope/errors.py`, `scope/guard.py` |
| S2 | Suite verified on Python 3.11.9 (plan p.3) in a side-by-side `red/.venv311` with the same package versions as `.venv` | no code change |
| S4 | ADR-001 decision 7, this section, README | docs |

Results (2026-12-12, Windows 11):

```
Python 3.12.10 (.venv)    -> 261 passed, 98% coverage (752 statements, 17 missed)
Python 3.11.9 (.venv311)  -> 261 passed, 98% coverage
ruff check src tests      -> All checks passed!
ruff format --check       -> 28 files already formatted
```

New tests:
* `unit/test_scope_pinning.py` (24 tests). Rebinding between check and connect; vetted IP
  instead of hostname, including through the real `SyncBackend` with sockets stubbed;
  mixed answers; fallback to the next vetted IP; IP literals; TLS SNI keeps the hostname;
  pinning on redirect hops; unix socket refused; unpinned inner transports rejected; async
  path; httpcore API tripwire.
* `unit/test_scope_guard.py` (+29). `vet_host` matches the URL rules and rejects malformed
  input; error messages, reprs and log lines are redacted.

Mutation checks (each reverted):
* Connecting to the hostname instead of the vetted IP made 14 sync and 3 async pinning
  tests fail.
* Putting the full URL back in the error message made 3 redaction tests fail.

Not changed: everything under `shared/`. The PoC v1.0 changes, the Finding schema, the
`scope.yaml` move, `poc_replay` and generated models all wait for team approval.

## 8. PoC v1.0 alignment (2026-12-12)

The PoC contract now follows Shared Technical Standards v1.0 (s.5, s.6.2). Design and the
A1–A3 implementation decisions: [ADR-003](../adr/ADR-003-poc-v1-alignment.md).

* **Schema and model:** `schema_version` and `created_at`; every field present (optional
  values as `null`); structured assertions; `{{sN.name}}` placeholders sourced through
  `depends_on`; `passed|failed` control-check outcomes; `vulnerable`/`patched` require a passing
  control check; limits of 1–10 steps, `s1`…`s10`, `timeout_ms` 100–30000, name ≤ 120,
  detail ≤ 1000; no HEAD/OPTIONS; no array bodies.
* **A1:** unverified candidates are Red-internal (`PocCandidate`,
  `red/tests/fixtures/poc_unverified_candidate.json`); the shared schema rejects them.
  `PocCandidate` and `PocReplay` are siblings under `PocBase`, so a candidate object is also
  rejected by any `PocReplay`-typed field.
* **A2:** secret headers accept only `{{sN.name}}` placeholders; `REDACTED` and
  `TOKEN_FROM_Sx` are rejected.
* **A3:** one-decimal `cvss_score` is enforced in the model and documented in the schema.

Results on Python 3.12.10 and 3.11.9 (after the B1 sibling-model fix): 781 passed, 99% coverage (`models/poc.py` 100%);
`ruff check` and `ruff format --check` clean. The parity catalogue now has 17 ASM + 79 PoC
broken documents, each rejected by both the schema and the model.
