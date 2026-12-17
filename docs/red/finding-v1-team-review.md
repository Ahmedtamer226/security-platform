# Finding v1.0: team review summary (for Youssef and Hamo)

**From:** Ahmed (Red) · **Date:** 2026-12-12 · **Status:** draft for review, not sent
**Full design:** `docs/adr/ADR-004-finding-v1-contract.md` (Proposed)

Finding v1.0 is the API-03 request body: a verified Red finding that GRC stores and Blue reads
through API-03R. You delegated the open technical questions (Q1–Q10) to ADR-004. Those decisions
take effect only when all three of us approve the `/shared/` pull request [STD §11]. That
approval is the formal record, so please review the points below before approving.

## 1. Decisions to review

| # | Decision | Affects |
|---|---|---|
| D1 / Q6 | A finding's PoC must be `replay.status = "verified"` **and** `replay.result = "vulnerable"`. Carried in the schema (`allOf`), so every consumer gets it | GRC validation; Blue gets a schema guarantee that every PoC it replays was verified as vulnerable |
| D2 / Q5 | Timestamp meaning and order: `poc.replay.verified_at ≤ poc.created_at ≤ detected_at`. `detected_at` is when Red creates the finding, not the POST time. Matches the Standards example and both PoC fixtures | GRC validation (422) |
| D4 | `cvss_score` must equal the CVSS 3.1 base score of `cvss_vector` | GRC needs its own calculator (422 on mismatch) |
| D5 | `chain_steps`: `order` runs 1..n, `poc_step_id` unique and in PoC step order, a step may be skipped, `description` 1–300 characters | GRC validation (422) |
| Q1 | GRC enforces D1, D2, D4 and D5 at API-03 | Hamo |
| Q3 | Request bodies over **1 MiB** are rejected with **422** and `error.code: "payload_too_large"` (422 because 413 is not an approved status code) | Hamo: `openapi.yaml` and GRC |
| Q4 | 409 body: `{finding_id, exercise_run_id, status: "duplicate", inherent_risk_updated: false, record}`, where `record` is the stored finding as `GET /api/v1/findings/{id}` returns it | Hamo: `openapi.yaml` and GRC |
| D3 / Q2 | The `sarif` log has exactly the Standards §6.1 example structure (`version`; one run with `tool.driver{name, version}`; one result `{ruleId, level, message{text}}`), every object closed, as Standards §2 requires. **Not a deviation** | GRC validation through the schema; Blue never receives `sarif` |
| Q8 | Red does not send findings with `cvss_score` 0.0. GRC still accepts 0.0, so no shared rule narrows | Information only |

## 2. Generated contract models (D8): no deviation remains

The PR follows Standards §10: the ASM, PoC and Finding models are **generated** from the
shared schemas with datamodel-code-generator 0.111.0 (pinned) into `shared/contracts/models/`
(import name `platform_contracts`). `generate.py --check` fails when the committed models
differ from a fresh generation, so CI can run it. Red's own rules sit in a Red layer that
subclasses the generated classes.

Please review two things before approving:

* **Generator configuration** (`generation.json`): explicit class names (no schema titles were
  changed for this), and a type override so an assertion value of `1` stays `1` instead of
  becoming `1.0`.
* **What the generated models alone do not check.** The generator does not translate the
  PoC schema's `if`/`then`/`else` and `not` rules (login step when auth is required; a
  passed control check needs auth validated and target reachable; vulnerable or patched
  needs a passed control check; assertion `json_path` only for `json_path_value`; no `..`
  in `evidence.artifact_ref`), and it lets the optional ASM arrays `params` and `fields`
  be `null`. **Hamo, Youssef:** if your service uses the generated models, also validate
  incoming documents against the JSON Schema (or add these rules). Red's layer enforces
  all of them.

D3 is **no longer a deviation** either: the earlier draft left the `sarif` object open, and it
is now closed as Standards §2 requires (see the table above).

## 3. GRC integration requirements (Hamo)

The Standards already require these: the schema, `verified` exactly `true` (422
`not_verified`), `replay.status = "verified"`, the four cross-field rules, the SARIF rules, a
one-decimal score, and 404, 409 and 422 `exercise_ended`.

Added by this ADR, if approved:

1. D1: `replay.result = "vulnerable"`. The schema does it; no extra code.
2. D2 timestamp order (422).
3. D4: your own CVSS 3.1 calculator, tested against `shared/fixtures/red/cvss31_vectors.json`
   (23 vectors with published scores) (422).
4. D5 chain rules (422).
5. Q3: 1 MiB limit, 422 `payload_too_large`, in `openapi.yaml`.
6. Q4: the 409 body above, in `openapi.yaml`.

The closed `sarif` log (D3) needs no GRC code beyond validating against the schema.

Recommended: parse timestamps as real dates, and reject a trailing newline in patterned
strings, because Python's `jsonschema` lets `$` match before a final `\n`.

**Blue (Youssef):** no new work. API-03R items carry the PoC unchanged, and D1 guarantees it
was verified as vulnerable.

## 4. For information: D7 secret-store clarification (Red-internal)

Before export, Red checks the finding for leaked secrets. Check 1 compares every string with
the secrets Red received during the run. That store holds **response-derived secrets only**
(session tokens, JWTs, cookies, CSRF tokens, API keys). Red's own synthetic lab login
credentials are never added, even if a response echoes them, because a chained PoC carries
them in its login step by approved design [STD §6.2, SRS A-01]. This needs no action from
GRC or Blue.

## 5. Proposed PR contents

The PR adds the draft schema `finding.schema.json` (closed `sarif`), two description sentences in
`poc_replay.schema.json`, the fixtures `findings_sample.json`, `findings_sample.sarif` and
`cvss31_vectors.json`, the generated models package `shared/contracts/models/` (generated
modules, `generate.py`, `generation.json`, `pyproject.toml`), and ADR-004. Red's local
implementation is not in the PR. It passes 1,316 tests, including tests showing the schema,
the generated models and the Red models reject the same documents (apart from the generator
limits listed in section 2).
