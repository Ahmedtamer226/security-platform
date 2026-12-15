"""M04-02 out-of-band callback probe (blind SSRF / blind interaction).

The ``evidence_observed`` answer for an ``oob_callback`` PoC: did the target reach out to
our out-of-band listener? This is the :class:`~red_team.verification.probes.EvidenceProbe`
whose verifier is ``oob_listener``.

A blind-SSRF step makes the target fetch a unique URL under the sanctioned OOB host
(``oob-listener.lab``, STD §8), carrying a per-attempt correlation **token** (a subdomain
label or a path segment). The listener records inbound hits by token. This probe pulls the
token out of the replayed step's URL and asks the listener whether that token was seen.

* **scoped by construction** - the token is only recognised under the configured OOB host,
  so the probe never attributes a hit to an arbitrary domain. The live listener binds the
  internal ``oob-listener.lab`` address only.
* **offline-testable** - the listener is injected behind :class:`OobListener`. The unit
  tests use :class:`InMemoryOobListener`; the live HTTP/DNS listener server is deferred to
  the Docker + lab run.
* **safe three-valued result** - no token in the URL, a listener error, or a non-OOB
  evidence type yields ``UNAVAILABLE``; a known token not seen is ``NOT_OBSERVED``.

Limitation: the token must appear in the step **URL** (a query parameter or the path). If a
PoC hides the OOB URL only in the request body, this probe cannot correlate it and returns
``UNAVAILABLE`` rather than guess.
"""

from __future__ import annotations

import logging
import re
from typing import Protocol, runtime_checkable

from red_team.models.poc import EvidenceType, Verifier
from red_team.verification.probes import Observation, ResponseView

log = logging.getLogger(__name__)

DEFAULT_OOB_HOST = "oob-listener.lab"
#: correlation label: a lowercase hex/alnum label, long enough not to collide by accident
_LABEL = r"[a-z0-9]{8,64}"


@runtime_checkable
class OobListener(Protocol):
    """Records and reports out-of-band hits by correlation token."""

    def seen(self, token: str) -> bool: ...


class InMemoryOobListener:
    """A listener backed by a set of tokens. Used by tests and as the live server's store."""

    def __init__(self) -> None:
        self._hits: set[str] = set()

    def record(self, token: str) -> None:
        self._hits.add(token)

    def seen(self, token: str) -> bool:
        return token in self._hits


class OobCallbackProbe:
    """OOB callback probe (module docstring)."""

    verifier: Verifier | None = Verifier.OOB_LISTENER

    def __init__(self, listener: OobListener, *, oob_host: str = DEFAULT_OOB_HOST) -> None:
        if not isinstance(listener, OobListener):
            raise TypeError("OobCallbackProbe needs an OobListener (seen(token))")
        self._listener = listener
        self._oob_host = oob_host
        host = re.escape(oob_host)
        # a token as a subdomain label (token.oob-listener.lab) or a path (oob-listener.lab/token)
        self._pattern = re.compile(
            rf"(?:(?P<sub>{_LABEL})\.)?{host}(?::\d+)?(?:/(?P<path>{_LABEL}))?"
        )

    def observe(self, evidence_type: EvidenceType, response: ResponseView) -> Observation:
        if evidence_type is not EvidenceType.OOB_CALLBACK:
            return Observation.UNAVAILABLE
        token = self._token(response.url)
        if token is None:
            log.debug("oob_probe found no correlation token under %s", self._oob_host)
            return Observation.UNAVAILABLE
        try:
            hit = self._listener.seen(token)
        except Exception:
            log.debug("oob_probe listener failed; reporting unavailable")
            return Observation.UNAVAILABLE
        return Observation.OBSERVED if hit else Observation.NOT_OBSERVED

    def _token(self, url: str) -> str | None:
        match = self._pattern.search(url.lower())
        if match is None:
            return None
        return match.group("sub") or match.group("path")
