# M07-04 — Virtual Patch Validation: live PoC-replay evidence

**Requirement (SRS M07-04):** Blue validates a virtual patch by replaying the finding's PoC
against the target and exporting the retest result (and KPIs) to GRC. A result counts as
`patched` only when the replay no longer reproduces the vulnerability *and* the control check
passes; a lab-twin *prediction* is never evidence.

**Status:** Verified (2026-12-26). The real Red replay engine was run live against an
authorized, disposable copy of the Red lab, through the pinned/guarded transport, covering the
vulnerable, patched/control and out-of-scope scenarios. Evidence below is reproducible from the
repo; no VM or external resource is required.

> Authorization: the team authorized executing M07-04 PoC replay against the designated
> capstone lab targets (2026-12-26), using a disposable environment. The disposable lab and the
> test image were torn down after the run; the user's running `secplat-*` stack, volumes and
> data were not touched.

## What was closed

The implementation gap was that Blue's container image never installed the `red_team` package,
so `RedLibraryReplayer` (the adapter onto Red's real `verification.replay`) could never be
constructed in production — the service always fell back to the deterministic lab-twin.

- `blue/Dockerfile` now installs `red_team` (core only, no Playwright/Chromium) plus
  `platform_contracts`, mirroring Red's own image minus `red/lab` and the browser extra.
- `blue/src/blue_team/config.py` adds `BLUE_LIVE_REPLAY` (off by default). When on it requires
  `MODE=integrated` and `BLUE_SCOPE_CONFIG` (the approved lab allowlist), or it refuses to start.
- `blue/src/blue_team/service.py::_default_replayer()` selects `RedLibraryReplayer(live=True)`
  through a `PinnedHTTPTransport`/`ScopeGuard` built from `BLUE_SCOPE_CONFIG` when the flag is
  on; otherwise the lab-twin prediction (unchanged, and still never reported as evidence).
- `blue/src/blue_team/integration/retest.py::RedLibraryReplayer` gained a `live` flag it passes
  through to `red_team.verification.replay`.

## Live-fire run (reproducible)

Disposable lab: `red/lab/docker-compose.yml` (vulnapp + oob), brought up under an isolated
Compose project (`-p red-lab-m0704`) with a non-conflicting subnet override (`172.29.0.0/16`)
so it never collides with the running stack's lab network. Test traffic went to the vulnapp's
host-published port `http://localhost:8099` (resolves to `127.0.0.1`, which is in
`red/config/scope.yaml`'s `allowed_networks`), so the custom subnet never needed allowlisting.

The driver builds a real `ScopeGuard` + `PinnedHTTPTransport` + `RedLibraryReplayer(live=True)`
and replays one PoC in three scenarios. Verbatim results (2026-12-26):

```
scope_decision allowed=False reason=host_not_allowlisted host=evil.example.com ips= url=http://evil.example.com/search
VULNERABLE-SCENARIO:           result='vulnerable',   control_check='passed', reason=None,                              replayer='red-replay-library'
PATCHED/CONTROL-SCENARIO:      result='patched',      control_check='passed', reason=None,                              replayer='red-replay-library'
OUT-OF-SCOPE-SCENARIO:         result='inconclusive', control_check='failed', reason='scope_refused:host_not_allowlisted', replayer='red-replay-library'
```

- **Vulnerable:** `GET /search?q='` → HTTP 500 with a `SQL error` body; the success assertion
  (`body_contains "SQL error"`) holds and the benign control (`/search?q=widget` → 200
  `no results`) passes → `vulnerable`, control `passed`. Real HTTP through the pinned transport.
- **Patched/control:** the same PoC with the injected step pointed at the benign query no longer
  reproduces the signature → `patched`, control `passed`. This is the virtual-patch-confirmed path.
- **Out-of-scope:** the same PoC pointed at `evil.example.com` is refused by the guard before any
  socket opens (`scope_decision allowed=False`) → `inconclusive`, `scope_refused`. The safety
  floor holds under live fire.

## Automated coverage in the suite

- `blue/tests/unit/test_live_replay.py` — `BLUE_LIVE_REPLAY=true` + `MODE=standalone` is refused;
  default settings select `LabTwinReplayer`; `BLUE_LIVE_REPLAY=true` + a valid `BLUE_SCOPE_CONFIG`
  selects `RedLibraryReplayer` with `live is True`.
- `blue/tests/unit/test_retest_and_kpi.py` — the retest→incident→GRC contract path: a virtual
  patch turns `vulnerable` into `patched`; blocking only the attacker or the login never yields a
  false `patched`; KPI definitions and incident cross-field rules. The service handles a live
  outcome and a lab-twin outcome through the *same* `out.contract()` → `incident.poc_retests` →
  API-04 push, so the live path reaches GRC by the same mechanism the integration tests exercise.
- Full Blue suite: 159 passed (prior run this engagement).

## Boundary / caveats

- `red_team` is installed in Blue's image core-only (no Playwright). The `dom_execution` browser
  verifier is M04-02's concern and is not used by Blue's retest path.
- The live replay is opt-in (`BLUE_LIVE_REPLAY`), integrated-mode only, and gated on an explicit
  `BLUE_SCOPE_CONFIG` allowlist — it cannot fire by accident, and it inherits Red's scope guard
  (public/metadata/multicast floor + DNS-rebinding defence).
