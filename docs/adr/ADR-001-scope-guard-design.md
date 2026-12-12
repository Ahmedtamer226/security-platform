# ADR-001: Scope guard design (M04-01)

**Status:** Accepted (Red Team, Milestone 1); amended 2026-12-12 (decision 7, connect-time
pinning) · **Date:** 2026-12-11 · **Owner:** Ahmed Tamer

## Context

SRS M04-01 (P0) requires a *hard-coded*, *transport-level* IP/domain allowlist
(127.0.0.1, localhost, Docker lab subnets) that blocks external and university traffic
*before socket connection*. The team plan adds that the allowlist lives in config, that
the resolved IP is what gets checked, that redirects are re-checked, and that one function
is used everywhere with no bypass.

## Decision

1. **Two layers.** A hard-coded deny floor in code (public, metadata, link-local,
   multicast, reserved) plus a YAML allowlist of human-approved hosts and networks. The
   config loader rejects any network outside the floor, so config can only *narrow* scope.
2. **Check every resolved IP**, not the hostname. One bad address rejects the whole name.
   IPv4-mapped IPv6 is normalised first.
3. **Strict host mode by default.** A DNS name must be explicitly listed *and* resolve
   inside an allowed network. The plan's looser "resolves into an approved subnet" mode is
   available as a flag, off by default.
4. **Enforce in the httpx transport.** `ScopeGuardedTransport` runs the guard before the
   inner transport. httpx re-enters the transport on every redirect hop, so redirects are
   re-checked without each engine having to remember. `build_scoped_client()` is the only
   sanctioned client. It refuses transport/proxy overrides and ignores proxy env vars.
5. **Fail closed** on any parse error, resolver error or empty answer. Decisions carry
   stable reason codes and are logged without query strings.
6. **Injectable resolver.** Tests use a static DNS table; nothing touches real DNS.
7. **Pin the socket to the vetted IPs (added 2026-12-12).** The URL check alone left a
   resolve-then-connect (TOCTOU) gap: httpx resolved the name a second time when it
   connected. The default inner transport is now `PinnedHTTPTransport`. It drives an
   httpcore connection pool whose network backend (`PinnedNetworkBackend`) calls
   `ScopeGuard.vet_host(host)` inside `connect_tcp` and connects only to the IP literals
   that same call vetted. Check and connect share one resolution. Details:
   * Built on **public** httpcore APIs only: `NetworkBackend`, `SyncBackend`,
     `AnyIOBackend`, `ConnectionPool(network_backend=...)`. These were checked against the
     installed httpx 0.29.0 / httpcore 1.0.9. We do not patch httpx's private `_pool`.
     `PinnedHTTPTransport` does the httpx-to-httpcore request/response and exception
     mapping itself, the same way httpx's `HTTPTransport` does. A tripwire test fails if a
     future httpcore removes any of these APIs.
   * TLS still uses the original hostname for SNI and certificate checks, because httpcore
     passes the origin host to `start_tls`; a test checks this.
   * If a vetted IP refuses the connection, the next vetted IP is tried. Unix sockets are
     refused, and proxies are never configured.
   * `ScopeGuardedTransport` / `build_scoped_client(inner=...)` accept only a pinned
     transport or `httpx.MockTransport`, which does no I/O. Any other transport raises
     `ValueError`, so the pinning cannot be bypassed.
   * The URL-level check stays as a fast first gate. It also covers scheme, userinfo, and
     redirect hops.
   * Scope error messages and `ScopeDecision` reprs never include query strings or
     userinfo (`errors.safe_url_for_log`); the full URL is still available as
     `decision.url`.

## Alternatives considered

* *Check URLs inside each engine.* Rejected: one forgotten call is a breach, and redirects
  are easy to miss.
* *Hostname-string allowlist only.* Rejected: defeated by DNS rebinding and by public DNS
  names pointing at internal or metadata IPs.
* *OS firewall / Docker network isolation only.* Necessary (`internal: true` network) but
  not sufficient on its own. It does not explain *why* a request was refused, cannot be
  unit-tested, and does not cover a developer running the agent on the host. We use both.

## Consequences

* Every Red request needs the guard. Later milestones must build HTTP clients only via
  `build_scoped_client()`, and Playwright must route through the same `check()`.
* The same transport also applies the API-02 correlation headers (SRS M01-03), added
  2026-12-12:
  * `ScopeGuardedTransport` and `AsyncScopeGuardedTransport` require a
    `CorrelationContext` (`scope/correlation.py`) at construction.
  * After the URL scope check they overwrite `X-Exercise-Run-ID` / `X-Attack-Stage` on
    every request and redirect hop, then hand off to the pinned transport.
  * Where the exercise ID comes from stays outside the scope package.
  * Tests: `tests/unit/test_correlation_headers.py`.
* The resolve-then-connect TOCTOU gap is closed (decision 7). Tests in
  `tests/unit/test_scope_pinning.py` cover it, and a deliberate un-pinning mutation makes
  17 of them fail.
* Remaining limitations:
  * The async backend resolves synchronously, so slow DNS briefly blocks the event loop.
  * Playwright (M04-02) does not use this backend and must re-check every navigation and
    sub-request through `check()`.
  * IP-literal URLs inside an allowed network are admitted even in strict-host mode. This is
    acceptable because Red is attached only to the lab network.
