"""Transport-level enforcement of the scope guard for httpx.

SRS M04-01 says the allowlist is enforced "transport-level ... before socket
connection". Two layers give that property:

1. ``ScopeGuardedTransport`` checks every request URL before it is handed on.
   httpx sends every redirect hop back through the transport, so each 3xx
   target is re-checked before its socket opens (plan rule 5), and no engine
   can forget the check - the only way to send is through here.
2. Its default inner transport, ``PinnedHTTPTransport``, drives an httpcore
   connection pool whose network backend re-vets the host at connect time and
   connects only to the vetted IPs (``pinned_backend.py``). This closes the
   resolve-then-connect DNS-rebinding (TOCTOU) gap.
3. The ``Host`` header must equal the checked URL's authority. The lab proxy
   routes ``juice-shop.lab`` and ``flask-lab.lab`` by hostname (STD s.8), so a
   different ``Host`` on an allowed URL would reach a site the guard never
   checked, through the vetted proxy IP. A request with a different or a
   duplicated ``Host`` is refused before it is sent.
4. Every request, redirect hops included, carries the API-02 correlation
   headers ``X-Exercise-Run-ID`` / ``X-Attack-Stage`` (SRS M01-03), taken from a
   required ``CorrelationContext`` and overwriting any caller-supplied value.

``PinnedHTTPTransport`` maps httpx <-> httpcore using public APIs only (the
same mapping httpx's own ``HTTPTransport`` performs) instead of patching
httpx's private connection pool.
"""

from __future__ import annotations

import contextlib
import ssl
from collections.abc import AsyncIterator, Iterable, Iterator
from typing import Any

import httpcore
import httpx

from red_team.scope.correlation import (
    CorrelationContext,
    apply_correlation_headers,
    require_correlation,
)
from red_team.scope.errors import OutOfScopeError
from red_team.scope.guard import ScopeDecision, ScopeGuard, ScopeReason
from red_team.scope.pinned_backend import AsyncPinnedNetworkBackend, PinnedNetworkBackend

# Most specific first: the first match wins.
_HTTPCORE_TO_HTTPX: tuple[tuple[type[Exception], type[httpx.TransportError]], ...] = (
    (httpcore.ConnectTimeout, httpx.ConnectTimeout),
    (httpcore.ReadTimeout, httpx.ReadTimeout),
    (httpcore.WriteTimeout, httpx.WriteTimeout),
    (httpcore.PoolTimeout, httpx.PoolTimeout),
    (httpcore.TimeoutException, httpx.TimeoutException),
    (httpcore.ConnectError, httpx.ConnectError),
    (httpcore.ReadError, httpx.ReadError),
    (httpcore.WriteError, httpx.WriteError),
    (httpcore.NetworkError, httpx.NetworkError),
    (httpcore.UnsupportedProtocol, httpx.UnsupportedProtocol),
    (httpcore.LocalProtocolError, httpx.LocalProtocolError),
    (httpcore.RemoteProtocolError, httpx.RemoteProtocolError),
    (httpcore.ProtocolError, httpx.ProtocolError),
)


@contextlib.contextmanager
def _map_httpcore_errors() -> Iterator[None]:
    """Re-raise httpcore errors as their httpx equivalents; scope errors pass through."""
    try:
        yield
    except Exception as exc:
        for source, target in _HTTPCORE_TO_HTTPX:
            if isinstance(exc, source):
                raise target(str(exc)) from exc
        raise


def _to_httpcore_request(request: httpx.Request) -> httpcore.Request:
    return httpcore.Request(
        method=request.method,
        url=httpcore.URL(
            scheme=request.url.raw_scheme,
            host=request.url.raw_host,
            port=request.url.port,
            target=request.url.raw_path,
        ),
        headers=request.headers.raw,
        content=request.stream,
        extensions=request.extensions,
    )


class _ResponseStream(httpx.SyncByteStream):
    def __init__(self, stream: Iterable[bytes]) -> None:
        self._stream = stream

    def __iter__(self) -> Iterator[bytes]:
        with _map_httpcore_errors():
            yield from self._stream

    def close(self) -> None:
        close = getattr(self._stream, "close", None)
        if close is not None:
            close()


class _AsyncResponseStream(httpx.AsyncByteStream):
    def __init__(self, stream: Any) -> None:
        self._stream = stream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        with _map_httpcore_errors():
            async for part in self._stream:
                yield part

    async def aclose(self) -> None:
        aclose = getattr(self._stream, "aclose", None)
        if aclose is not None:
            await aclose()


class PinnedHTTPTransport(httpx.BaseTransport):
    """httpx transport whose sockets connect only to guard-vetted IPs.

    ``network_backend`` replaces the *real* socket layer underneath the pinning
    (tests pass a recording mock); the pinning itself cannot be removed.
    """

    def __init__(
        self,
        guard: ScopeGuard,
        *,
        network_backend: httpcore.NetworkBackend | None = None,
        verify: ssl.SSLContext | bool = True,
    ) -> None:
        self._pool = httpcore.ConnectionPool(
            ssl_context=httpx.create_ssl_context(verify=verify, trust_env=False),
            network_backend=PinnedNetworkBackend(guard, network_backend),
            retries=0,
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if not isinstance(request.stream, httpx.SyncByteStream):
            raise TypeError("PinnedHTTPTransport needs a sync request stream")
        with _map_httpcore_errors():
            resp = self._pool.handle_request(_to_httpcore_request(request))
        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_ResponseStream(resp.stream),  # type: ignore[arg-type]
            extensions=resp.extensions,
        )

    def close(self) -> None:
        self._pool.close()


class AsyncPinnedHTTPTransport(httpx.AsyncBaseTransport):
    """Async twin of :class:`PinnedHTTPTransport`."""

    def __init__(
        self,
        guard: ScopeGuard,
        *,
        network_backend: httpcore.AsyncNetworkBackend | None = None,
        verify: ssl.SSLContext | bool = True,
    ) -> None:
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(verify=verify, trust_env=False),
            network_backend=AsyncPinnedNetworkBackend(guard, network_backend),
            retries=0,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if not isinstance(request.stream, httpx.AsyncByteStream):
            raise TypeError("AsyncPinnedHTTPTransport needs an async request stream")
        with _map_httpcore_errors():
            resp = await self._pool.handle_async_request(_to_httpcore_request(request))
        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_AsyncResponseStream(resp.stream),
            extensions=resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


def _ensure_host_header_matches_url(request: httpx.Request) -> None:
    """Exactly one ``Host`` header, equal (case-insensitively) to the URL authority.

    httpx sets ``Host`` from the URL itself (and again on each redirect hop), so
    only a caller-supplied override can fail this check.
    """
    values = request.headers.get_list("host")
    expected = request.url.netloc.decode("ascii").lower()
    if len(values) != 1 or values[0].lower() != expected:
        raise OutOfScopeError(
            ScopeDecision(
                str(request.url),
                False,
                ScopeReason.HOST_HEADER_MISMATCH,
                "the Host header must be exactly the URL's host[:port]",
                request.url.host,
            )
        )


def _require_safe_inner(inner: object, allowed: tuple[type, ...]) -> None:
    """Only pinned transports (production) or MockTransport (tests, no I/O) may sit inside."""
    if not isinstance(inner, allowed):
        names = ", ".join(t.__name__ for t in allowed)
        raise ValueError(f"inner transport must be one of: {names}; got {type(inner).__name__}")


def require_replay_transport(transport: object, *, live: bool) -> None:
    """Gate the transport the R1 engines and replay may use.

    Off by default (``live=False``), only an ``httpx.MockTransport`` is allowed: the
    attack engines and verification are offline unless a caller explicitly opts in. With
    ``live=True`` a :class:`PinnedHTTPTransport` is *also* allowed -- the scope-guarded lab
    transport, which refuses any host the guard did not vet and pins the connect to the
    vetted IPs. Nothing else is ever accepted, so there is no path to a raw socket. The
    opt-in only authorises the transport *type*; the scope guard still vets every request
    and every connect, so ``live=True`` cannot reach a target outside the allowlist.
    """
    allowed = (httpx.MockTransport, PinnedHTTPTransport) if live else (httpx.MockTransport,)
    if type(transport) not in allowed:
        got = type(transport).__name__
        if live:
            raise ValueError(
                "live transport must be an httpx.MockTransport or a PinnedHTTPTransport "
                f"(the scope-guarded lab transport); got {got}"
            )
        raise ValueError(
            "offline only: transport must be an httpx.MockTransport; pass live=True to allow "
            f"the scope-guarded lab transport (PinnedHTTPTransport); got {got}"
        )


class ScopeGuardedTransport(httpx.BaseTransport):
    """Scope check + API-02 correlation headers on every request and redirect hop.

    Order per request: (1) the URL scope check, (2) the ``Host`` header check,
    (3) overwrite ``X-Exercise-Run-ID`` / ``X-Attack-Stage`` from the correlation
    context, (4) hand on to the pinned inner transport, which re-vets at connect time.
    A missing context is refused at construction, so no request can be sent
    untagged.
    """

    def __init__(
        self,
        guard: ScopeGuard,
        inner: httpx.BaseTransport | None = None,
        *,
        correlation: CorrelationContext,
    ) -> None:
        self._correlation = require_correlation(correlation)
        if inner is None:
            inner = PinnedHTTPTransport(guard)
        _require_safe_inner(inner, (PinnedHTTPTransport, httpx.MockTransport))
        self._guard = guard
        self._inner = inner

    @property
    def inner(self) -> httpx.BaseTransport:
        return self._inner

    @property
    def correlation(self) -> CorrelationContext:
        return self._correlation

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self._guard.ensure_in_scope(str(request.url))  # raises OutOfScopeError
        _ensure_host_header_matches_url(request)
        apply_correlation_headers(request.headers, self._correlation)  # SRS M01-03
        return self._inner.handle_request(request)

    def close(self) -> None:
        self._inner.close()


class AsyncScopeGuardedTransport(httpx.AsyncBaseTransport):
    """Async twin of :class:`ScopeGuardedTransport`."""

    def __init__(
        self,
        guard: ScopeGuard,
        inner: httpx.AsyncBaseTransport | None = None,
        *,
        correlation: CorrelationContext,
    ) -> None:
        self._correlation = require_correlation(correlation)
        if inner is None:
            inner = AsyncPinnedHTTPTransport(guard)
        _require_safe_inner(inner, (AsyncPinnedHTTPTransport, httpx.MockTransport))
        self._guard = guard
        self._inner = inner

    @property
    def inner(self) -> httpx.AsyncBaseTransport:
        return self._inner

    @property
    def correlation(self) -> CorrelationContext:
        return self._correlation

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self._guard.ensure_in_scope(str(request.url))
        _ensure_host_header_matches_url(request)
        apply_correlation_headers(request.headers, self._correlation)
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def _refuse_bypass_options(kwargs: dict[str, Any]) -> None:
    for forbidden in ("transport", "mounts", "proxy", "trust_env"):
        if forbidden in kwargs:
            raise ValueError(f"{forbidden!r} cannot be overridden on a scoped client")


def build_scoped_client(
    guard: ScopeGuard,
    inner: httpx.BaseTransport | None = None,
    *,
    correlation: CorrelationContext,
    **kwargs: Any,
) -> httpx.Client:
    """The only sanctioned way to build an HTTP client in the Red service.

    ``trust_env=False`` stops HTTP(S)_PROXY / NO_PROXY environment variables
    from routing traffic around the guard. ``inner`` defaults to a pinned
    transport and may only be a pinned transport or ``httpx.MockTransport``.
    ``correlation`` is required: every request carries the API-02 headers,
    overwriting any value a caller set.
    """
    _refuse_bypass_options(kwargs)
    transport = ScopeGuardedTransport(guard, inner, correlation=correlation)
    return httpx.Client(transport=transport, trust_env=False, **kwargs)


def build_async_scoped_client(
    guard: ScopeGuard,
    inner: httpx.AsyncBaseTransport | None = None,
    *,
    correlation: CorrelationContext,
    **kwargs: Any,
) -> httpx.AsyncClient:
    """Async twin of :func:`build_scoped_client` (same refusals, same tagging)."""
    _refuse_bypass_options(kwargs)
    transport = AsyncScopeGuardedTransport(guard, inner, correlation=correlation)
    return httpx.AsyncClient(transport=transport, trust_env=False, **kwargs)
