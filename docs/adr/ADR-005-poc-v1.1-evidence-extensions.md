# ADR-005: PoC v1.1 evidence extensions for error-based SQLi, CORS and clickjacking

**Status:** Proposed (2026-12-14) — awaiting Red + Blue + GRC approval · **Date:** 2026-12-14 · **Owner:** Ahmed Tamer (Red)

> This is a **proposal for a shared-contract change**, to be reviewed alongside
> `shared/contracts-v1`. It does **not** change the live PoC v1.0 schema. Per STD §11,
> any `/shared` change needs approval from all three members; nothing here is applied
> until that approval. Until then the affected detections ship as flagged, non-exported
> `WebWeakness` records (see "Interim behaviour").

## Context

SRS **M02-02** requires the Red engine to find XSS, **SQLi (error, boolean, time-based)**,
SSRF, session fixation/hijacking, **CORS misconfiguration** and **clickjacking**. The
M02-02 offline slice (commit `937e99e`) detects reflected XSS, error-based SQLi, CORS and
clickjacking.

Reflected XSS fits the contract cleanly: it uses `evidence.type = dom_execution`, verified
by the `playwright` DOM probe (M04-02). The other three do not, and PoC v1.0 gives no way
to express them without mislabelling:

1. **No matching `EvidenceType`.** The non-probe evidence kinds are `cross_account`,
   `state_change` and `prompt_leak`. None describes a database-error leak or a response-
   header misconfiguration. The `timing_diff` / `response_diff` verifier covers *blind*
   SQLi (statistical diffs), not error-based SQLi, whose proof is a DB error string in the
   body.
2. **No `header` assertion subject.** `AssertionSubject` is `status | body_contains |
   json_path_value | evidence_observed | elapsed_ms`. CORS and clickjacking are facts about
   **response headers** (`Access-Control-Allow-Origin` / `-Credentials`, `X-Frame-Options`,
   CSP `frame-ancestors`), which no current subject can test.

Rather than force these into `state_change` or smuggle header checks into `body_contains`,
Red is raising the gap for a contract decision.

## Decision requested

Extend the shared PoC contract to **v1.1** (backward compatible: all v1.0 PoCs stay valid;
new enum values are additive). Two changes:

### 1. `error_based` evidence type + `response_signature` verifier (error-based SQLi)

Add to `EvidenceType`: `error_based`. Add to `Verifier`: `response_signature`. Extend the
`EVIDENCE_VERIFIER` table: `error_based → response_signature`.

`response_signature` is a **deterministic, response-only** verifier (no out-of-band probe,
like `two_account` / `state_check`): the proof is the PoC's own success assertion matching
a known error signature in the response body. A PoC of this kind would carry a success
assertion `{subject: body_contains, op: contains, value: "<db error substring>"}` on the
injection step, and a failure assertion on the benign step. The replay library verifies it
from the recorded responses; no new probe is needed.

- Example success: step `s2` `body_contains contains "You have an error in your SQL syntax"`.
- CWE-89, MITRE T1190; `vulnerability.category = web`.

### 2. A way to assert on response headers (CORS, clickjacking)

Two options; Red's recommendation is **2a**.

- **2a (recommended): a `response_header` assertion subject.** Add to `AssertionSubject`:
  `response_header`. When used, a new optional `Assertion.header_name` field names the
  header (lowercased); `op` + `value` test its value (`eq`, `contains`, `not_contains`),
  and `op present/absent` could test existence. Pair with a new `header_exposure` evidence
  type and a `response_signature` (or dedicated `header_check`) verifier. This keeps CORS
  and clickjacking as first-class, response-only verifiable findings.
  - CORS: assert `access-control-allow-origin` equals the probe origin **and**
    `access-control-allow-credentials` contains `true`. CWE-942.
  - Clickjacking: assert `x-frame-options` absent **and** CSP has no `frame-ancestors`.
    CWE-1021.
- **2b (minimal): a `header_exposure` evidence type only**, verified by a probe-style
  check that reads the headers it recorded. Avoids touching `AssertionSubject` but needs a
  verifier that inspects headers, which is effectively a probe and less transparent than an
  assertion.

### Schema/representation impact (for the `/shared` PR)

- `shared/contracts/schemas/poc_replay.schema.json`: add the new enum members; add the
  optional `header_name` (and `AssertionSubject` member) under option 2a; extend the
  `EVIDENCE_VERIFIER` mapping. All additive.
- `red/src/red_team/models/poc.py`: mirror the enum/field additions; extend the
  `json_path`-style cross-field validator so `header_name` is required for the
  `response_header` subject and null otherwise (parallel to the existing `json_path_value`
  rule).
- Blue (M07-04 replay) and GRC (M01-04 ingestion) must accept the new enum values. Because
  the change is additive, existing fixtures and findings are unaffected.

## Interim behaviour (in effect now, until approval)

The M02-02 engine detects error-based SQLi, CORS and clickjacking and records them as
`WebWeakness` objects (`red/src/red_team/orchestrator/web_session.py`). These are **not**
`PocCandidate`s, never enter the R1 verify-then-promote gate, and are never exported.
`discover()` yields only `PocCandidate`s (reflected-XSS today). This keeps the anti-
hallucination guarantee (M04-03) intact while the taxonomy question is open.

## Consequences

- **If approved:** error-based SQLi, CORS and clickjacking become verifiable, exportable
  findings; the engine maps each `WebWeakness` to a v1.1 `PocCandidate`. No v1.0 PoC
  changes meaning.
- **If declined / changed:** the detections remain flagged `WebWeakness` triage output, and
  Red documents that M02-02's SQLi-error/CORS/clickjacking coverage is detection-only under
  PoC v1.0.

## Open questions for the team

- Option **2a** (`response_header` subject) vs **2b** (header evidence type only)?
- Is `error_based` the right granularity, or should error- and boolean-based SQLi share one
  deterministic `response_signature` verifier with a `timing_diff` sibling for time-based?
- GRC (Hamo): does the API-03 ingestion schema enum-validate `evidence.type` / `verifier`
  strictly (so it must be bumped in lockstep), or does it accept unknown members?
