"""Exceptions raised by the scope guard (M04-01)."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from red_team.scope.guard import ScopeDecision


#: A JWT-shaped or 32+ hex-digit path segment (reset links, session or API tokens).
_TOKEN_SEGMENT_RE = re.compile(
    r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*|[0-9a-fA-F]{32,}"
)


def safe_url_for_log(url: object) -> str:
    """Return ``scheme://host/path`` only, with token-shaped path segments as ``{token}``.

    Query strings, fragments and ``user:password@`` userinfo can carry tokens
    or credentials, so they never reach logs or exception messages (plan p.14).
    A path segment can carry one too (``/reset/<token>``), so such segments are masked.
    """
    if not isinstance(url, str):
        return "<non-string url>"
    try:
        p = urlsplit(url)
        path = "/".join(
            "{token}" if _TOKEN_SEGMENT_RE.fullmatch(seg) else seg for seg in p.path.split("/")
        )
        return f"{p.scheme}://{p.hostname or ''}{path}"[:300]
    except ValueError:
        return "<unparseable>"


class ScopeError(Exception):
    """Base class for every scope-related failure."""


class ScopeConfigError(ScopeError):
    """The allowlist configuration is missing, malformed or unsafe.

    Raised at load time, so a bad config stops the service before any
    request can be made (fail closed).
    """


class OutOfScopeError(ScopeError):
    """A destination was refused by the scope guard.

    Carries the full :class:`ScopeDecision` so callers can still read the
    reason code (and, programmatically, the full URL) without re-running the
    check. The message itself is redacted: no query string, no userinfo.
    """

    def __init__(self, decision: ScopeDecision) -> None:
        self.decision = decision
        super().__init__(
            f"Out of scope [{decision.reason.value}]: "
            f"{safe_url_for_log(decision.url)} - {decision.detail}"
        )
