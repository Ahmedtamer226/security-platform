"""HTTP middleware: request IDs, body-size limit, security headers, JSON logging."""

from __future__ import annotations

import json
import logging
import sys
import time
import uuid

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    # The API serves JSON only; the Swagger UI paths get a relaxed policy below.
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
}
_DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")

access_log = logging.getLogger("grc.access")


class RequestContextMiddleware(BaseHTTPMiddleware):
    # Only the PDF upload endpoints (regulations, SLAs) may receive large bodies.
    UPLOAD_PATHS = frozenset({"/api/v1/regulations/documents", "/api/v1/bcm/sla"})

    def __init__(self, app, max_body_bytes: int, max_upload_bytes: int) -> None:  # noqa: ANN001
        super().__init__(app)
        self.max_body_bytes = max_body_bytes
        self.max_upload_bytes = max_upload_bytes

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        request_id = str(uuid.uuid4())
        request.state.request_id = request_id
        started = time.perf_counter()

        length = request.headers.get("content-length")
        limit = (
            self.max_upload_bytes
            if request.method == "POST" and request.url.path in self.UPLOAD_PATHS
            else self.max_body_bytes
        )
        if length is not None and length.isdigit() and int(length) > limit:
            response: Response = JSONResponse(
                status_code=413,
                content={
                    "error": {
                        "code": "payload_too_large",
                        "message": "Request body too large",
                        "field": None,
                    }
                },
            )
        else:
            response = await call_next(request)

        for name, value in SECURITY_HEADERS.items():
            if name == "Content-Security-Policy" and request.url.path.startswith(_DOCS_PATHS):
                continue
            response.headers.setdefault(name, value)
        response.headers["X-Request-ID"] = request_id

        access_log.info(
            "request",
            extra={
                "event": "http.request",
                "exercise_run_id": request.headers.get("X-Exercise-Run-ID"),
                "http": {
                    "method": request.method,
                    "path": request.url.path,
                    "status": response.status_code,
                    "duration_ms": round((time.perf_counter() - started) * 1000, 1),
                    "request_id": request_id,
                },
            },
        )
        return response


class JsonFormatter(logging.Formatter):
    """JSON lines {ts, level, service, exercise_run_id, event, message} (Standards §2)."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)),
            "level": record.levelname,
            "service": "grc",
            "exercise_run_id": getattr(record, "exercise_run_id", None),
            "event": getattr(record, "event", record.name),
            "message": record.getMessage(),
        }
        for key in ("http", "audit"):
            if hasattr(record, key):
                payload[key] = getattr(record, key)
        if record.exc_info:
            payload["exception"] = record.exc_info[0].__name__ if record.exc_info[0] else None
        return json.dumps(payload, default=str)


def configure_logging(level: str) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    # Uvicorn's own access log would print raw headers-free lines; ours replaces it.
    logging.getLogger("uvicorn.access").disabled = True
