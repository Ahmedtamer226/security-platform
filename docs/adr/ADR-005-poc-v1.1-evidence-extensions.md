# ADR-005: PoC v1.1 evidence extensions for web and API detections

**Status:** Partially accepted (2026-12-26) — §5 (`boolean_diff`) and §6 (`session_fixation`)
implemented and exported; §1–§4 and option 3a remain proposed · Proposed 2026-12-14, extended
2026-12-15 and 2026-12-17 · **Owner:** Ahmed Tamer (Red)

> This began as a **proposal for a shared-contract change**. On 2026-12-26 the team
> authorized the two M02-02 extensions (§5 boolean-based blind SQLi, §6 session
> fixation/hijacking) to be implemented, so the live `poc_replay.schema.json` now carries
> `boolean_diff` / `session_fixation` evidence types and the `session_check` verifier. The
> remaining extensions (§1 error-signature granularity, §2 header subject, §3/3a weak-JWT
> credential carry, §4 info-disclosure) are **not** applied: those detections still ship as
> flagged, non-exported `WebWeakness` / `ApiWeakness` records (see "Interim behaviour").
>
> See "Decision (2026-12-26)" below for exactly what changed and the evidence.

## Context

Two engines reach the same wall: real, detectable vulnerabilities that PoC v1.0 cannot
express as a verifiable replay.

SRS **M02-02** requires XSS, **SQLi (error, boolean, time-based)**, SSRF, session
fixation/hijacking, **CORS misconfiguration** and **clickjacking**. The offline slice
(commit `937e99e`) detects reflected XSS, error-based SQLi, CORS and clickjacking. SRS
**M02-05** requires BOLA, **weak JWT/bearer validation** and **exposed debug endpoints**
(commit `d9accf7`).

The pieces that fit the contract cleanly already ship as verifiable findings: reflected XSS
(`dom_execution` via the `playwright` probe, M04-02), **blind SSRF** (`oob_callback` via the
`OobCallbackProbe`), **time-based blind SQLi** (`timing_diff` via the `ResponseDiffProbe`) and
BOLA (`cross_account` via `two_account`, reusing the M02-03 object-access detection). The
rest do not fit, and v1.0 gives no way to express them without mislabelling. As of
2026-12-17 the M02-02 slice also implements **boolean-based blind SQLi** and **session
fixation/hijacking** as flagged `WebWeakness` records, which raise two further gaps (4 and 5
below). Five distinct gaps in all:

1. **No matching `EvidenceType` for a deterministic response-body signature.** The non-probe
   evidence kinds are `cross_account`, `state_change` and `prompt_leak`. None describes a
   database-error leak (error-based SQLi, whose proof is a DB error string in the body — not
   the *blind* `timing_diff`/`response_diff` path), an **authentication bypass** (a forged
   JWT accepted where a valid session is required), or **information disclosure** (a debug
   surface answering unauthenticated).
2. **No `header` assertion subject.** `AssertionSubject` is `status | body_contains |
   json_path_value | evidence_observed | elapsed_ms`. CORS and clickjacking are facts about
   **response headers** (`Access-Control-Allow-Origin` / `-Credentials`, `X-Frame-Options`,
   CSP `frame-ancestors`), which no current subject can test.
3. **No way to carry an attacker-minted credential in a step.** A PoC `Authorization` (or
   `Cookie`) header must be a `{{<step>.<name>}}` placeholder extracted from a prior login
   response. A forged token (`alg:none`, a tampered claim) is minted by the attacker, not
   extracted — so a weak-JWT attack cannot be written as a v1.0 PoC at all, independent of
   gap 1.
4. **No `EvidenceType` for a cross-response content diff.** Boolean-based blind SQLi proves
   itself by comparing **two** responses — an always-true predicate reproduces the benign
   baseline, an always-false one diverges — with no DB error (gap 1 is single-response) and
   no timing change (`timing_diff` is time, not content). No single-response evidence kind
   and no assertion subject can express "step A's body equals the baseline's and step B's
   does not".
5. **No `EvidenceType` for a session-handling flaw.** Session fixation/hijacking proves
   itself by **identity across steps**: a session id planted before login is still the
   authenticated session afterwards (the login issued no fresh `Set-Cookie`). That is neither
   a single response signature nor a header *value* test — it is a relation between a planted
   request cookie and the post-login session identity, which no v1.0 subject can state.

Rather than force these into `state_change` or smuggle header/credential/diff facts into
`body_contains`, Red is raising the gaps for one contract decision.

## Decision requested

Extend the shared PoC contract to **v1.1** (backward compatible: all v1.0 PoCs stay valid;
new enum values are additive). Six changes.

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

### 3. `auth_bypass` evidence type — and attacker-minted credentials (weak JWT/bearer)

Add to `EvidenceType`: `auth_bypass`. Add to `Verifier`: `response_signature` (shared with
§1) or a dedicated `auth_check`; `EVIDENCE_VERIFIER`: `auth_bypass → <chosen>`. The proof is
response-only and deterministic: the forged-token step returns an authenticated success
(e.g. `status eq 200` plus a `json_path_value` for the victim's identity) while a control
step with a malformed/absent token returns `401/403`. CWE-287/CWE-345; MITRE T1550.

This needs **gap 3** resolved too, or the forged token has nowhere to live. Options:

- **3a (recommended): a per-step `forged_credentials` field** (an explicit, non-extracted
  header value a step may set), permitted **only** for steps whose evidence type is
  `auth_bypass`, and **only** against an allowlisted scope host — so the "literal credential
  in a header" rule is relaxed exactly where the attack *is* minting a credential, and
  nowhere else. The value is a synthetic lab token; the replay library still runs the full
  scope guard before sending.
- **3b: keep the placeholder rule** and accept that weak-JWT stays a flagged detection only.
  Red's view: 3b leaves a required SRS M02-05 class permanently unverifiable, so 3a is
  preferred despite being the only non-additive change here (it loosens a validation rule,
  guarded by the `auth_bypass` type + scope allowlist).

### 4. `info_disclosure` evidence type (exposed debug endpoints)

Add to `EvidenceType`: `info_disclosure`, verified by `response_signature` (§1). The proof
is response-only: an unauthenticated request returns `status eq 200` plus a
`body_contains` of a diagnostic marker (e.g. `"systemProperties"`, an introspection schema,
`"DEBUG = True"`), while a control confirms the surface is not meant to be public. CWE-215;
MITRE T1592. Fully additive (no credential or header-subject change needed).

### 5. `boolean_diff` evidence type + `response_diff` verifier (boolean-based blind SQLi)

Add to `EvidenceType`: `boolean_diff`. Reuse the existing blind-SQLi `response_diff`
`Verifier` (today it backs `timing_diff`) extended to compare **content**, or add a
dedicated `content_diff` verifier; `EVIDENCE_VERIFIER`: `boolean_diff → response_diff`.
The proof is a cross-step content relation over three recorded responses — benign baseline,
always-true predicate, always-false predicate — so it needs either a probe that is handed
all three (like `ResponseDiffProbe` for timing) or a new multi-step assertion form that can
say "the true-predicate step's body matches the baseline step's and the false-predicate
step's does not". Red's recommendation: a `ResponseDiffProbe`-style content comparator, so
boolean- and time-based blind SQLi share the `response_diff` provenance and neither is a
single-response assertion. CWE-89; MITRE T1190; `vulnerability.category = web`.

### 6. `session_fixation` evidence type (session fixation / hijacking)

Add to `EvidenceType`: `session_fixation`, with a `session_check` verifier (probe-style, it
reads the session cookie it recorded). The proof is response-only but spans the login step:
a session id supplied on the request (a synthetic, attacker-chosen value) is still the
authenticated session after a `200` login — i.e. the login response issued no `Set-Cookie`
that rotates it. This needs **gap 3's** relaxation too (a step must be allowed to *set* a
non-extracted `Cookie`, the planted id), scoped — as in §3a — to `session_fixation` steps
against an allowlisted host. Control: the same flow against a fixation-safe app rotates the
id, so the planted value does **not** survive. CWE-384; MITRE T1563.

### Schema/representation impact (for the `/shared` PR)

- `shared/contracts/schemas/poc_replay.schema.json`: add the new `EvidenceType` members
  (`error_based`, `header_exposure`, `auth_bypass`, `info_disclosure`, `boolean_diff`,
  `session_fixation`), the new `Verifier` member(s) (`response_signature`, optional
  `header_check`/`auth_check`/`content_diff`/`session_check`; `response_diff` reused for
  `boolean_diff`), the `response_header` `AssertionSubject` + optional `header_name` (option
  2a), the optional per-step `forged_credentials` (option 3a, reused by §6's planted cookie),
  and the extended `EVIDENCE_VERIFIER` mapping. All additive **except** 3a, which relaxes the
  sensitive-header/cookie placeholder rule for `auth_bypass` and `session_fixation` steps
  only.
- `red/src/red_team/models/poc.py`: mirror the enum/field additions; extend the
  `json_path`-style cross-field validators so `header_name` is required for the
  `response_header` subject (and null otherwise), and `forged_credentials` is accepted only
  on an `auth_bypass` step against an allowlisted host.
- Blue (M07-04 replay) and GRC (M01-04 ingestion) must accept the new enum values. The
  additive parts leave existing fixtures and findings unaffected; the 3a rule change needs a
  Blue replay-side review because it widens what a valid PoC may send.

## Decision (2026-12-26)

The team accepted §5 and §6 only, resolving the two open questions that bear on them:

- **§5 — boolean-based blind SQLi:** `boolean_diff` is its own `EvidenceType`, reusing the
  existing `response_diff` verifier (same provenance as time-based: "compare this response to
  a benign baseline"). The `ResponseDiffProbe` gained an optional `ContentSampler` so one
  probe class serves both timing and content diffs. A boolean PoC asserts `evidence_observed`
  **false** on the always-true-predicate step (it matches the baseline) and **true** on the
  always-false-predicate step (it diverges); both must hold for `vulnerable`.
- **§6 — session fixation:** `session_fixation` is its own `EvidenceType` with a dedicated
  `session_check` verifier (`SessionCheckProbe`), rather than reusing `cross_account` /
  `state_change`. The proof is the login step's own `Set-Cookie`, so the replay engine now
  captures response headers (`Exchange.headers`, `ResponseView.headers`). §3a's relaxation is
  **not** adopted; instead a single narrow carve-out (`FIXATION_COOKIE_RE`,
  `name=fixation-plant-<8–64>`) lets a step carry the planted literal cookie, and a cross-field
  rule in `PocBase` refuses that pattern on any step whose `evidence.type` is not
  `session_fixation`. Both the Pydantic validator and the generated schema `patternProperties`
  enforce it.

Both new types are in `PROBE_EVIDENCE`, so they can only promote when their probe reports
`OBSERVED` during replay — the anti-hallucination gate (M04-03) is unchanged. Neither touches
the meaning of any existing v1.0 PoC.

**Evidence:** `red/src/red_team/verification/{timing_probe,session_probe}.py`,
`red/src/red_team/orchestrator/web_session.py` (`_boolean_sqli_candidate`,
`_session_fixation_candidate`) and `hypotheses.py` (planner wiring); shared contract +
regenerated `platform_contracts`; tests in `test_timing_probe.py`, `test_session_probe.py`,
and the two end-to-end `test_orchestrator_web_session.py::test_*_is_verified_and_exported`
cases that drive a full `run_engine` → `promote` to a `vulnerable` `PocReplay`. Full Red
suite: 2981 passed, 1 skipped (2026-12-26).

## Interim behaviour (for the extensions still proposed)

- **M02-02** records error-based SQLi, CORS and clickjacking as `WebWeakness`
  (`red/src/red_team/orchestrator/web_session.py`). Boolean-based blind SQLi and session
  fixation/hijacking now export as verifiable findings (see the decision above).
- **M02-05** records weak-JWT and exposed-debug as `ApiWeakness`
  (`red/src/red_team/orchestrator/api_mobile.py`).

These remaining classes are not `PocCandidate`s; none enters the R1 verify-then-promote gate;
none is exported. This keeps the anti-hallucination guarantee (M04-03) intact while the rest
of the taxonomy question is open.

## Consequences

- **If approved:** all these classes become verifiable, exportable findings; each engine maps
  its `WebWeakness`/`ApiWeakness` records to v1.1 `PocCandidate`s. No v1.0 PoC changes
  meaning (except that 3a widens what an `auth_bypass` or `session_fixation` step may carry).
- **If declined / changed:** the detections remain flagged triage output, and Red documents
  that M02-02's error-/boolean-SQLi, CORS, clickjacking and session-fixation coverage and
  M02-05's weak-JWT/debug coverage is detection-only under PoC v1.0.

## Open questions for the team

- Option **2a** (`response_header` subject) vs **2b** (header evidence type only)?
- Option **3a** (relax the credential rule for `auth_bypass` steps, so weak-JWT is
  verifiable) vs **3b** (keep weak-JWT detection-only)? This is the one non-additive choice.
- Is `error_based` the right granularity? Red's current split (§1, §5): error-based SQLi is
  a single-response signature (`response_signature`), boolean-based is a cross-response
  content diff (`boolean_diff` → `response_diff`, sharing provenance with time-based). Agree,
  or collapse them?
- §6: is `session_fixation` its own evidence type with a `session_check` verifier, or should
  session identity across steps reuse the `cross_account`/`state_change` machinery? And is
  reusing §3a's relaxation for the planted cookie acceptable to Blue's replay side?
- Should `response_signature` back all four response-only types (§1, §3, §4) or should
  `auth_bypass` / `header_exposure` get dedicated verifiers for clearer provenance?
- GRC (Hamo): does the API-03 ingestion schema enum-validate `evidence.type` / `verifier`
  strictly (so it must be bumped in lockstep), or does it accept unknown members?
