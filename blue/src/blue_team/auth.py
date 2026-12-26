"""Who may read incident data and who may change containment (M07-02 approval, M01-06).

Fail closed: a read of incident data or a state-changing call is served only when the caller can be verified with a
mechanism that really exists.

* **integrated** - the caller's GRC session (``Authorization: Bearer``) is checked against
  GRC ``GET /api/v1/auth/me``. Only a human session with an approver role passes, and the
  recorded analyst is the GRC username, never a value taken from the request body. The
  shared analyst token is not a human identity and is not accepted.
* **standalone** - there is no GRC, so ``X-Analyst-Token`` must equal ``BLUE_ANALYST_TOKEN``.
  With no token configured, both kinds of call are refused.

Tokens are never logged.
"""

from __future__ import annotations

import hmac
import json
import urllib.error
import urllib.request

from blue_team.config import Settings

DEFAULT_APPROVER_ROLES = ("soc_analyst", "ciso")
DEFAULT_READER_ROLES = ("soc_analyst", "ciso", "admin")


class AuthError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


class Authenticator:
    def __init__(self, settings: Settings, *, analyst_token: str | None, opener=urllib.request.urlopen):
        self.mode = settings.mode
        self.grc_base_url = (settings.grc_base_url or "").rstrip("/")
        self.roles = frozenset(settings.soar.get("approver_roles", DEFAULT_APPROVER_ROLES))
        self.readers = frozenset(settings.soar.get("reader_roles", DEFAULT_READER_ROLES))
        self._token = analyst_token or None
        self.opener = opener

    def verify(self, authorization: str | None, analyst_token: str | None, *, read: bool = False) -> str | None:
        """The verified analyst's name, or ``None`` when the mechanism proves possession of
        the standalone token but not a personal identity. Raises :class:`AuthError`."""
        if self.mode == "integrated":
            return self._grc_identity(authorization, self.readers if read else self.roles)
        if self._token is None:
            raise AuthError(503, "approval_unavailable",
                            "BLUE_ANALYST_TOKEN is not configured, so no caller can be verified")
        if not analyst_token or not hmac.compare_digest(analyst_token.encode(), self._token.encode()):
            raise AuthError(401, "unauthorized", "missing or bad analyst token")
        return None

    def _grc_identity(self, authorization: str | None, roles: frozenset[str]) -> str:
        scheme, _, bearer = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not bearer.strip():
            raise AuthError(401, "unauthorized", "sign in to GRC: a human session is required")
        req = urllib.request.Request(self.grc_base_url + "/api/v1/auth/me",
                                     headers={"Authorization": f"Bearer {bearer.strip()}",
                                              "Accept": "application/json"})
        try:
            with self.opener(req, timeout=3) as resp:
                who = json.loads(resp.read())
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise AuthError(401, "unauthorized", "GRC rejected the session") from e
            raise AuthError(503, "approval_unavailable", "GRC could not verify the session") from e
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            raise AuthError(503, "approval_unavailable", "GRC could not verify the session") from e
        if not isinstance(who, dict) or who.get("kind") != "human":
            raise AuthError(403, "forbidden", "a human session is required")
        if who.get("role") not in roles:
            raise AuthError(403, "forbidden", "this role may not see or change containment data")
        name = str(who.get("actor", "")).removeprefix("user:")
        if not name:
            raise AuthError(503, "approval_unavailable", "GRC returned no user name")
        return name
