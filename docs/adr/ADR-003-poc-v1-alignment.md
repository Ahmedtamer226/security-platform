# ADR-003: PoC Replay v1.0 alignment with the Shared Technical Standards

**Status:** Accepted (2026-12-12) · **Date:** 2026-12-12 · **Owner:** Ahmed Tamer (Red)

## Context

The Shared Technical Standards v1.0 (approved by Red, Blue and GRC) define the PoC replay
object in section 6.2 and the replay outcome rule in section 5. The Milestone 1 PoC schema
(v0) followed the team plan's example and differed in about 15 places. All of the
differences break compatibility with v0. Three points the approved text left open were
settled as implementation decisions (A1–A3, below).

## Decision

`shared/contracts/schemas/poc_replay.schema.json` and `red/src/red_team/models/poc.py`
implement section 6.2 exactly:

| Area | v1.0 rule |
|---|---|
| Version and time | `schema_version: "1.0"` and `created_at` (UTC, whole seconds on output) are required |
| Nulls | every field is required; optional values are present as `null`. `extract` is `{}` when empty, never `null` |
| Steps | 1–10; `step_id` `s1`…`s10`; methods `GET\|POST\|PUT\|PATCH\|DELETE`; `body` is an object, a string or `null`; `timeout_ms` 100–30000 |
| Expected | steps: `{status (required int), json_path, body_contains}`; control check: `{status, body_contains}` |
| Limits | `vulnerability.name` ≤ 120; `evidence.detail` ≤ 1000 |
| Assertions | structured: `{step_id, subject, op, value, json_path}`; `json_path` is required for `json_path_value` and `null` otherwise; at least one success assertion; every `step_id` must be a step |
| Placeholders | `{{<step_id>.<name>}}` in url, headers and body. In a step, the source must be listed in that step's `depends_on` and must extract `name`. In the control check, it must be a step that extracts `name` |
| Control check | `result` and `replay.control_check` are `passed\|failed` (`not_run` removed) |
| Outcome rule | `vulnerable` and `patched` require `control_check = passed`; anything else is `inconclusive` |
| Verifier | must match `evidence.type` (team plan p.13) |
| URLs | `PocReplay.hosts_outside(ScopeConfig.allowed_hosts)` lists any step or benign-request host not in `scope.yaml` (config only, no DNS). The replay library will run the full scope guard before sending |

### Implementation decisions A1–A3 (confirmed 2026-12-12)

* **A1: only verified PoCs cross a service boundary.** In the shared schema and `PocReplay`,
  `replay.result`, `verified_at` and `verifier` are required and cannot be null. Unverified
  candidates are Red-internal: `PocCandidate` (the same shape, with a nullable replay outcome
  and `status` fixed to `unverified`, and `is_exportable` always false). `PocCandidate` and
  `PocReplay` are siblings: both derive from `PocBase`, which holds the shared fields and
  cross-field rules. A candidate is therefore never `isinstance` of `PocReplay`, and a
  `PocReplay`-typed field in another model rejects a candidate object. Its fixture moved to
  `red/tests/fixtures/`. The shared schema rejects it, which a parity test asserts. A candidate
  whose control check never ran records `failed`, because v1.0 has only `passed|failed` and a
  check that did not run did not pass.
* **A2: secret headers carry only `{{sN.name}}` placeholders**, optionally after a
  `Bearer`/`Basic`/`Token` prefix and with `; name={{sN.name}}` parameters. `REDACTED` and
  `TOKEN_FROM_Sx` are rejected. Separators are `[ \t]`, not `\s`, so the schema also rejects
  a line break inside a value. The model additionally refuses all control characters and
  matches the whole string. A test asserts that the model's regexes are identical to the
  schema's.
* **A3: `cvss_score` has one decimal place**, enforced in Red's model and by GRC validation.
  The schema documents this in `description` and does not use `multipleOf` (ADR-002:
  `multipleOf` on binary floats is not portable).

## Consequences

* Python's `jsonschema` lets a pattern's `$` match before a final `\n`, so a schema-only
  Python validator accepts a trailing newline on patterned strings. ECMA-262 validators (ajv)
  and the Red model reject it. A Python consumer (GRC) must match whole strings or refuse
  `\n` itself.
* All v0 PoC documents fail v1.0 validation. The two shared fixtures were migrated, and
  nothing else produced v0 PoCs.
* Text that only looks like a placeholder (`{{7*7}}`, `{{ s1.token }}`) is request data and
  is left alone, so template-style test inputs remain possible.
* What the standard does not define: how a `value` type must match a given `subject`/`op`
  (for example `status` with `contains`). That belongs to the replay library's evaluation
  rules, not to the schema.
* Generated contract models (Standards s.10) and the shared replay library are separate
  later tasks. When the models are generated, the cross-field rules above stay in a
  handwritten Red validation layer, as s.10 allows for internal models.

## Replay library (R1) decisions open for team review

Recorded 2026-12-14 after the R1 review (`red/src/red_team/verification/`). Blue's M07-04
retest will use the same library, so each point affects Blue as well as Red.

### R1-a: 401 on a non-setup step

**Status:** open for team decision (needs Youssef's and Hamo's agreement)

STD §5 says auth failure is `inconclusive`. The shared `poc_chain_idor.json` lists
`status eq 401` on its attack step `s2` as a *failure* (patched) assertion. Currently the
PoC's assertions decide, so a 401 on `s2` gives `patched`; a failed login or setup step is
always `inconclusive` (`auth_failed`/`setup_failed`). Pinned, not endorsed, by
`test_open_team_decision_401_on_the_idor_attack_step_is_currently_patched`.
Ahmed's leaning: the fixture wins, and STD §5 is clarified so "auth failure" means a failed
login or setup step only.

### R1-b: contradictory evidence is `inconclusive` (B2)

**Status:** open for team decision (deliberate deviation; Blue to acknowledge)

When every success assertion holds but a failure assertion also holds, the replay returns
`inconclusive` with reason `contradictory_evidence`, and `promote()` refuses it. This is
stricter than the literal STD §5 rule, which looks only at the success assertions and the
control check. It is deliberate: a PoC whose own "patched" signal fires must not be verified
(anti-hallucination). An unknown failure verdict likewise gives `evidence_unavailable`.

### R1-c: new limits from B4 and H1

**Status:** open for team decision (the URL limit needs a contract change to lift)

* Extracted values may not appear anywhere in a step or control URL (path, query, fragment
  or host), because `httpx` and the scope guard log request URLs and a value may be a
  secret. A PoC therefore cannot reuse a discovered object ID in a path until the contract
  gives extracted values a "non-sensitive" marker. The refusal matches any `{{` in a URL,
  so the template-style text this ADR keeps as request data (`{{7*7}}`, see Consequences)
  cannot appear in a replayed URL either; headers and bodies are unaffected.
* A `ReplayOutcome` is valid only in the process that produced it, and promotes at most
  once. Promotion must happen right after the replay; a stored or copied outcome is refused.
