"""M04-02 headless-browser DOM-execution probe (Playwright-backed).

The ``evidence_observed`` answer for a ``dom_execution`` PoC: did a reflected payload
actually run script in a real browser? Only a browser can say, so this is the
:class:`~red_team.verification.probes.EvidenceProbe` whose verifier is ``playwright``.

Design:

* **scope-guarded** - the response URL is re-checked against the run's
  :class:`~red_team.scope.ScopeGuard` before anything renders, and the browser context
  aborts *every* network request, so rendering a captured response can never reach out to
  a real host (defence in depth: the replay already fetched it through the guard);
* **offline-testable** - the browser work lives behind an injectable :class:`BrowserRunner`.
  The unit tests pass a fake runner, so they prove the probe's decision logic with no
  browser and no network. The real :class:`PlaywrightBrowserRunner` renders the captured
  HTML in headless Chromium; the live run against the lab waits for Docker and lab
  authorization, so it is not exercised by the unit suite;
* **safe three-valued result** - any runner error, an out-of-scope URL, or a non-DOM
  evidence type yields ``UNAVAILABLE`` (replay stays ``inconclusive``), never a guessed
  ``OBSERVED`` or ``NOT_OBSERVED``.

Execution oracle: the runner reports whether script ran, signalled either by a JavaScript
dialog (``alert``/``confirm``/``prompt``) firing or by the page setting a sentinel global.
Playwright is imported lazily inside the real runner, so this module (and the whole test
suite) imports fine without the optional ``browser`` extra installed.
"""

from __future__ import annotations

import logging
from typing import Protocol, runtime_checkable

from red_team.models.poc import EvidenceType, Verifier
from red_team.scope import OutOfScopeError, ScopeGuard
from red_team.verification.probes import Observation, ResponseView

log = logging.getLogger(__name__)

#: default JS global a payload may set to signal execution; also watched as a dialog
DEFAULT_SENTINEL = "__redteam_dom_exec__"
DEFAULT_TIMEOUT_MS = 3000


@runtime_checkable
class BrowserRunner(Protocol):
    """Renders captured HTML and reports whether script executed."""

    def detect_execution(
        self, html: str, *, base_url: str, sentinel: str, timeout_ms: int
    ) -> bool: ...


class PlaywrightDomProbe:
    """DOM-execution probe (module docstring). ``runner`` defaults to the real browser."""

    verifier: Verifier | None = Verifier.PLAYWRIGHT

    def __init__(
        self,
        guard: ScopeGuard,
        *,
        runner: BrowserRunner | None = None,
        sentinel: str = DEFAULT_SENTINEL,
        timeout_ms: int = DEFAULT_TIMEOUT_MS,
    ) -> None:
        if not isinstance(guard, ScopeGuard):
            raise TypeError("PlaywrightDomProbe needs the run's ScopeGuard")
        self._guard = guard
        self._runner = runner if runner is not None else PlaywrightBrowserRunner()
        self._sentinel = sentinel
        self._timeout_ms = timeout_ms

    def observe(self, evidence_type: EvidenceType, response: ResponseView) -> Observation:
        if evidence_type is not EvidenceType.DOM_EXECUTION:
            return Observation.UNAVAILABLE
        try:
            self._guard.ensure_in_scope(response.url)
        except OutOfScopeError:
            log.warning("dom_probe refused an out-of-scope response url")
            return Observation.UNAVAILABLE
        html = response.body.decode("utf-8", "replace")
        try:
            fired = self._runner.detect_execution(
                html, base_url=response.url, sentinel=self._sentinel, timeout_ms=self._timeout_ms
            )
        except Exception:  # the interface treats any probe failure as "no proof either way"
            log.debug("dom_probe runner failed; reporting unavailable")
            return Observation.UNAVAILABLE
        return Observation.OBSERVED if fired else Observation.NOT_OBSERVED


class PlaywrightBrowserRunner:
    """Renders captured HTML in headless Chromium with all network blocked.

    The live path, exercised in the authorized lab/Docker run rather than the unit suite.
    """

    def __init__(self, *, headless: bool = True) -> None:
        self._headless = headless

    def detect_execution(  # pragma: no cover - launches a real browser (live path)
        self, html: str, *, base_url: str, sentinel: str, timeout_ms: int
    ) -> bool:
        from playwright.sync_api import sync_playwright

        fired = False
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=self._headless)
            try:
                context = browser.new_context()
                # nothing the captured page references may leave the sandbox
                context.route("**/*", lambda route: route.abort())
                page = context.new_page()

                def _on_dialog(dialog: object) -> None:
                    nonlocal fired
                    fired = True
                    dialog.dismiss()  # type: ignore[attr-defined]

                page.on("dialog", _on_dialog)
                page.add_init_script(f"window['{sentinel}'] = false;")
                page.set_content(html, wait_until="load", timeout=timeout_ms)
                page.wait_for_timeout(min(timeout_ms, 500))
                if page.evaluate(f"Boolean(window['{sentinel}'])"):
                    fired = True
            finally:
                browser.close()
        return fired
