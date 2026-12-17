"""GRC client: API-01 ``GET /api/v1/assets/profile`` and API-03 ``POST /api/v1/findings``
(SRS M01-02, M02-01, M04-04; STD s.1, s.4).

Rules from the Shared Technical Standards:

* ``X-Service-Token`` on every request; Red's token is ``RED_SERVICE_TOKEN``, 64 hex
  characters (STD s.7). It is never logged and never shown in ``repr``.
* 500 ms for an API-01 read (STD s.4). Enforced as a deadline for the *whole*
  attempt (connect, headers and body), not only per socket operation, so a server
  that trickles bytes cannot stretch an attempt.
* A slow or down peer: retry twice, after 1 s and then 3 s (STD s.1). Retried:
  timeouts, connection errors and 5xx. Not retried: 4xx (the request itself is
  wrong: 401 bad token, 403 wrong caller, 404 unknown asset) and invalid responses.
  Queueing to disk applies to POSTs (API-03), not to this read; after the last
  retry the caller gets :class:`GrcUnavailableError` and decides (MODE=standalone
  reads the fixture instead, STD s.1).
* Strict response validation: status 200, ``application/json``, at most
  :data:`MAX_RESPONSE_BYTES`, strict JSON (no NaN/Infinity), every item an
  :class:`~red_team.recon.targets.AssetProfile`, no duplicate ``asset_id``, and with
  ``?asset_id=`` only that asset.

Security controls. GRC is on the ``core`` network (STD s.8), outside the lab
allowlist, so these calls do not go through the target scope guard (which would
need GRC in ``scope.yaml``, i.e. in attack scope). They get controls of their own:

* :class:`GrcOriginTransport` sends only to the configured GRC origin, with a ``Host``
  header equal to it; any other destination is refused before it is sent;
* no redirects, no environment proxies (``trust_env=False``), no API-02 attack headers;
* the service token can never go to a target: a base URL whose host is in the lab
  allowlist (``allowed_hosts``) or is an IP literal inside ``allowed_networks`` is
  refused at construction.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlsplit

import httpx

from red_team.models.common import UUID4_PATTERN
from red_team.recon.targets import AssetProfile, AssetProfileError, decode_asset_profiles
from red_team.scope import ScopeConfig
from red_team.scope.config import normalize_ip

log = logging.getLogger(__name__)

API01_PATH = "/api/v1/assets/profile"
API03_PATH = "/api/v1/findings"
EX01_ACTIVE_PATH = "/api/v1/exercises/active"
SERVICE_AUTH_HEADER = "X-Service-Token"
#: STD s.4: 500 ms for API-01 reads (EX-01 active-read shares the read deadline).
API01_TIMEOUT_S = 0.5
#: STD s.4: 5 s for an API-03 POST.
API03_TIMEOUT_S = 5.0
#: STD s.1: retry twice, after 1 s and then 3 s.
RETRY_DELAYS_S: tuple[float, ...] = (1.0, 3.0)
#: Upper bound on a response body [REC]: 10-15 assets are far below it.
MAX_RESPONSE_BYTES = 1_048_576


@dataclass(frozen=True, slots=True)
class PostOutcome:
    """A terminal, non-retried API-03 result: ``accepted`` (201) or ``duplicate`` (409).

    Both are idempotent successes - a 409 means GRC already holds this finding id and will
    not double-apply risk (STD s.3, HTTP 409) - so neither is re-queued. ``finding_id`` is the
    id GRC echoed, if the body carried one.
    """

    status: Literal["accepted", "duplicate"]
    finding_id: str | None


@dataclass(frozen=True, slots=True)
class ActiveExercise:
    """The one active exercise GRC reports (EX-01). Its id goes in every lab request/finding."""

    exercise_run_id: str
    name: str
    status: str
    started_at: str | None


_TOKEN_RE = re.compile(r"[0-9a-f]{64}")
_UUID4_RE = re.compile(UUID4_PATTERN)


class GrcError(Exception):
    """Base class for GRC client failures. Messages never contain the token."""


class GrcRejectedError(GrcError):
    """GRC answered with a 4xx: the request is wrong, so it is not retried."""

    def __init__(self, status: int, code: str | None) -> None:
        self.status = status
        self.code = code
        suffix = f" ({code})" if code else ""
        super().__init__(f"GRC rejected the request: HTTP {status}{suffix}")


class GrcInvalidResponseError(GrcError):
    """The response breaks the API-01 contract; it is not retried."""


class NoActiveExerciseError(GrcError):
    """EX-01 answered 404: no exercise is active, so Red must not send lab traffic."""


class GrcUnavailableError(GrcError):
    """Every attempt failed with a timeout, a connection error or a 5xx."""

    def __init__(self, attempts: tuple[str, ...]) -> None:
        self.attempts = attempts
        super().__init__(f"GRC unavailable after {len(attempts)} attempts: {', '.join(attempts)}")


@dataclass(frozen=True, slots=True)
class GrcSettings:
    """``GRC_BASE_URL`` and ``RED_SERVICE_TOKEN`` (STD s.8 ``.env``)."""

    base_url: str
    token: str = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.token, str) or _TOKEN_RE.fullmatch(self.token) is None:
            raise ValueError("RED_SERVICE_TOKEN must be 64 lower-case hex characters")
        try:
            parts = urlsplit(self.base_url)
            _ = parts.port
        except (ValueError, TypeError) as exc:
            raise ValueError("GRC_BASE_URL is not a valid URL") from exc
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("GRC_BASE_URL must be an http(s) URL with a host")
        if parts.username is not None or parts.password is not None:
            raise ValueError("GRC_BASE_URL must not contain credentials")
        if parts.path not in ("", "/") or parts.query or parts.fragment:
            raise ValueError("GRC_BASE_URL must be an origin only (no path, query or fragment)")

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> GrcSettings:
        missing = [k for k in ("GRC_BASE_URL", "RED_SERVICE_TOKEN") if not env.get(k)]
        if missing:
            raise ValueError(f"missing environment variables: {', '.join(missing)}")
        return cls(env["GRC_BASE_URL"], env["RED_SERVICE_TOKEN"])

    @property
    def origin(self) -> tuple[str, str, int]:
        parts = urlsplit(self.base_url)
        default = 443 if parts.scheme == "https" else 80
        return parts.scheme, (parts.hostname or "").lower(), parts.port or default


def _origin_of(url: httpx.URL) -> tuple[str, str, int]:
    default = 443 if url.scheme == "https" else 80
    return url.scheme, url.host.lower(), url.port or default


class GrcOriginTransport(httpx.BaseTransport):
    """Sends a request only when its origin is the GRC origin and ``Host`` matches."""

    def __init__(self, settings: GrcSettings, inner: httpx.BaseTransport | None = None) -> None:
        if inner is None:
            inner = httpx.HTTPTransport(retries=0, trust_env=False)
        if not isinstance(inner, httpx.HTTPTransport | httpx.MockTransport):
            raise ValueError("inner transport must be httpx.HTTPTransport or httpx.MockTransport")
        self._origin = settings.origin
        self._inner = inner

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if _origin_of(request.url) != self._origin:
            raise GrcError("refused: request is not addressed to the configured GRC origin")
        hosts = request.headers.get_list("host")
        if len(hosts) != 1 or hosts[0].lower() != request.url.netloc.decode("ascii").lower():
            raise GrcError("refused: the Host header must be the GRC origin")
        return self._inner.handle_request(request)

    def close(self) -> None:
        self._inner.close()


def _refuse_lab_hosts(settings: GrcSettings, scope: ScopeConfig) -> None:
    """The service token must never be sent to an attack target."""
    host = settings.origin[1].rstrip(".")
    if host in scope.allowed_hosts:
        raise ValueError("GRC_BASE_URL points at a lab target host; refusing to send the token")
    try:
        ip = normalize_ip(ipaddress.ip_address(host))
    except ValueError:
        return
    if any(ip in net for net in scope.allowed_networks if net.version == ip.version):
        raise ValueError("GRC_BASE_URL points into the lab networks; refusing to send the token")


class _RetryableError(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason


class GrcClient:
    """Red's GRC client. Use as a context manager, or call :meth:`close`."""

    def __init__(
        self,
        settings: GrcSettings,
        *,
        scope: ScopeConfig,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        _refuse_lab_hosts(settings, scope)
        self._settings = settings
        self._sleep = sleep
        self._clock = clock
        self._client = httpx.Client(
            base_url=settings.base_url,
            transport=GrcOriginTransport(settings, transport),
            timeout=httpx.Timeout(API01_TIMEOUT_S),
            follow_redirects=False,
            trust_env=False,
        )

    def __enter__(self) -> GrcClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    # ---- API-01 ----------------------------------------------------------------------

    def fetch_asset_profiles(self, asset_id: str | None = None) -> list[AssetProfile]:
        """API-01: every asset profile, or the one named by ``asset_id``."""
        params: dict[str, str] = {}
        if asset_id is not None:
            if not isinstance(asset_id, str) or _UUID4_RE.fullmatch(asset_id) is None:
                raise ValueError("asset_id must be a canonical lower-case UUID v4")
            params["asset_id"] = asset_id

        failures: list[str] = []
        delays = (0.0, *RETRY_DELAYS_S)
        for attempt, delay in enumerate(delays, start=1):
            if delay:
                self._sleep(delay)
            try:
                body = self._get_once(API01_PATH, params)
            except _RetryableError as exc:
                failures.append(exc.reason)
                log.warning("grc_api01 attempt=%d outcome=retryable reason=%s", attempt, exc.reason)
                continue
            assets = self._validate_assets(body, asset_id)
            log.info("grc_api01 attempt=%d outcome=ok assets=%d", attempt, len(assets))
            return assets
        raise GrcUnavailableError(tuple(failures))

    # ---- EX-01 active-exercise read --------------------------------------------------

    def fetch_active_exercise(self) -> ActiveExercise:
        """EX-01: the one active exercise. Raises :class:`NoActiveExerciseError` on a 404.

        A 404 is GRC's answer that nothing is active; per STD s.3 Red must then refuse to
        send any lab traffic, so it is surfaced distinctly and never retried.
        """
        failures: list[str] = []
        for attempt, delay in enumerate((0.0, *RETRY_DELAYS_S), start=1):
            if delay:
                self._sleep(delay)
            try:
                body = self._get_once(EX01_ACTIVE_PATH, {})
            except _RetryableError as exc:
                failures.append(exc.reason)
                log.warning("grc_ex01 attempt=%d outcome=retryable reason=%s", attempt, exc.reason)
                continue
            except GrcRejectedError as exc:
                if exc.status == 404:
                    log.info("grc_ex01 attempt=%d outcome=none_active", attempt)
                    raise NoActiveExerciseError("GRC reports no active exercise") from exc
                raise
            exercise = _validate_active_exercise(body)
            log.info("grc_ex01 attempt=%d outcome=ok", attempt)
            return exercise
        raise GrcUnavailableError(tuple(failures))

    # ---- internals -------------------------------------------------------------------

    def _get_once(self, path: str, params: dict[str, str]) -> bytes:
        """One attempt within the deadline. Returns the body of a 200 JSON response."""
        start = self._clock()
        headers = {SERVICE_AUTH_HEADER: self._settings.token, "Accept": "application/json"}
        try:
            with self._client.stream("GET", path, params=params, headers=headers) as response:
                status = response.status_code
                if status >= 500:
                    raise _RetryableError(f"http_{status}")
                body = self._read_body(response, start, API01_TIMEOUT_S)
        except httpx.TimeoutException as exc:
            raise _RetryableError("timeout") from exc
        except httpx.TransportError as exc:
            raise _RetryableError(f"transport_error:{type(exc).__name__}") from exc

        if 400 <= status < 500:
            raise GrcRejectedError(status, _error_code(body))
        if status != 200:
            raise GrcInvalidResponseError(f"unexpected HTTP {status} (API-01 answers 200)")
        content_type = response.headers.get("content-type", "")
        if content_type.split(";")[0].strip().lower() != "application/json":
            raise GrcInvalidResponseError("response is not application/json")
        return body

    # ---- API-03 ----------------------------------------------------------------------

    def post_finding(self, data: bytes) -> PostOutcome:
        """API-03: POST the export-guarded finding bytes to ``/api/v1/findings``.

        ``data`` is sent on the wire unchanged (it was serialised once by the export guard).
        Retries only a timeout, a connection error or a 5xx (after 1 s then 3 s); a 201 or
        409 is a terminal success and a 4xx (422 ``schema_invalid`` / ``not_verified``, 401,
        403, ...) is a terminal :class:`GrcRejectedError` - neither is retried. When every
        attempt failed the caller gets :class:`GrcUnavailableError` and queues to disk.
        """
        if not isinstance(data, bytes):
            raise TypeError("post_finding needs the export-guarded finding bytes")
        failures: list[str] = []
        for attempt, delay in enumerate((0.0, *RETRY_DELAYS_S), start=1):
            if delay:
                self._sleep(delay)
            try:
                outcome = self._post_once(API03_PATH, data)
            except _RetryableError as exc:
                failures.append(exc.reason)
                log.warning("grc_api03 attempt=%d outcome=retryable reason=%s", attempt, exc.reason)
                continue
            log.info("grc_api03 attempt=%d outcome=%s", attempt, outcome.status)
            return outcome
        raise GrcUnavailableError(tuple(failures))

    def _post_once(self, path: str, data: bytes) -> PostOutcome:
        start = self._clock()
        headers = {
            SERVICE_AUTH_HEADER: self._settings.token,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        try:
            with self._client.stream(
                "POST", path, content=data, headers=headers, timeout=httpx.Timeout(API03_TIMEOUT_S)
            ) as response:
                status = response.status_code
                if status >= 500:
                    raise _RetryableError(f"http_{status}")
                body = self._read_body(response, start, API03_TIMEOUT_S)
        except httpx.TimeoutException as exc:
            raise _RetryableError("timeout") from exc
        except httpx.TransportError as exc:
            raise _RetryableError(f"transport_error:{type(exc).__name__}") from exc

        if status in (201, 409):
            return PostOutcome("accepted" if status == 201 else "duplicate", _finding_id_of(body))
        if 400 <= status < 500:
            raise GrcRejectedError(status, _error_code(body))
        raise GrcInvalidResponseError(f"unexpected HTTP {status} (API-03 answers 201/409/422)")

    def _read_body(self, response: httpx.Response, start: float, deadline_s: float) -> bytes:
        chunks: list[bytes] = []
        size = 0
        for chunk in response.iter_bytes():  # decoded: the cap bounds the expanded size
            size += len(chunk)
            if size > MAX_RESPONSE_BYTES:
                raise GrcInvalidResponseError(f"response larger than {MAX_RESPONSE_BYTES} bytes")
            if self._clock() - start > deadline_s:
                raise _RetryableError("deadline")
            chunks.append(chunk)
        if self._clock() - start > deadline_s:
            raise _RetryableError("deadline")
        return b"".join(chunks)

    @staticmethod
    def _validate_assets(body: bytes, asset_id: str | None) -> list[AssetProfile]:
        try:
            assets = decode_asset_profiles(body)  # same path as Standalone Mode fixtures
        except AssetProfileError as exc:
            raise GrcInvalidResponseError(f"response {exc}") from None
        if asset_id is not None and any(str(a.asset_id) != asset_id for a in assets):
            raise GrcInvalidResponseError("response contains assets other than the requested one")
        return assets


def _error_code(body: bytes) -> str | None:
    """``error.code`` of the STD error body, if the body has that shape."""
    try:
        code = json.loads(body)["error"]["code"]
    except (ValueError, TypeError, KeyError, UnicodeDecodeError):
        return None
    return code if isinstance(code, str) and len(code) <= 64 else None


def _finding_id_of(body: bytes) -> str | None:
    """The ``finding_id`` GRC echoed on a 201/409, if the body carried a valid one."""
    try:
        value = json.loads(body)["finding_id"]
    except (ValueError, TypeError, KeyError, UnicodeDecodeError):
        return None
    return value if isinstance(value, str) and _UUID4_RE.fullmatch(value) else None


def _validate_active_exercise(body: bytes) -> ActiveExercise:
    """Parse and check the EX-01 200 body: a UUID v4 id and an 'active' status."""
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise GrcInvalidResponseError("EX-01 response is not JSON") from exc
    if not isinstance(data, dict):
        raise GrcInvalidResponseError("EX-01 response is not an object")
    run_id = data.get("exercise_run_id")
    if not isinstance(run_id, str) or _UUID4_RE.fullmatch(run_id) is None:
        raise GrcInvalidResponseError("EX-01 exercise_run_id is not a canonical UUID v4")
    if data.get("status") != "active":
        raise GrcInvalidResponseError("EX-01 exercise is not active")
    name = data.get("name")
    started_at = data.get("started_at")
    return ActiveExercise(
        exercise_run_id=run_id,
        name=name if isinstance(name, str) else "",
        status="active",
        started_at=started_at if isinstance(started_at, str) else None,
    )
