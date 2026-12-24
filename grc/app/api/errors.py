"""Exception handlers that turn every error into the shared envelope."""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.exceptions import APIError, json_pointer

log = logging.getLogger("grc.errors")


def _envelope(status: int, code: str, message: str, field: str | None) -> JSONResponse:
    return JSONResponse(
        status_code=status, content={"error": {"code": code, "message": message, "field": field}}
    )


async def api_error_handler(_: Request, exc: APIError) -> JSONResponse:
    return JSONResponse(status_code=exc.status_code, content=exc.to_body())


async def validation_error_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    errors = exc.errors()
    if any(e.get("type") == "json_invalid" for e in errors):
        return _envelope(400, "bad_json", "Request body is not valid JSON", None)
    # verified != true has its own code (SRS M01-04), even if other fields also fail.
    for e in errors:
        if tuple(e.get("loc", ())) == ("body", "verified"):
            return _envelope(422, "not_verified", "verified must be true", "/verified")
    first = errors[0] if errors else {"loc": (), "msg": "Invalid request"}
    # e["msg"] never contains the submitted value; e["input"] (which might) is not echoed.
    return _envelope(
        422,
        "schema_invalid",
        f"Invalid request data: {first['msg']}",
        json_pointer(first.get("loc", ())),
    )


async def http_error_handler(_: Request, exc: StarletteHTTPException) -> JSONResponse:
    code = {401: "unauthorized", 403: "forbidden", 404: "not_found"}.get(
        exc.status_code, "schema_invalid"
    )
    if exc.status_code == 405:
        code = "not_found"
    message = exc.detail if isinstance(exc.detail, str) else "Request failed"
    return _envelope(exc.status_code, code, message, None)


async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
    # Log the type and request id only; never the request body or secrets.
    log.error(
        "unhandled error",
        extra={
            "event": "http.error",
            "http": {
                "path": request.url.path,
                "error": type(exc).__name__,
                "request_id": getattr(request.state, "request_id", None),
            },
        },
    )
    return _envelope(500, "internal", "Internal server error", None)


def register(app: FastAPI) -> None:
    app.add_exception_handler(APIError, api_error_handler)
    app.add_exception_handler(RequestValidationError, validation_error_handler)
    app.add_exception_handler(StarletteHTTPException, http_error_handler)
    app.add_exception_handler(Exception, unhandled_error_handler)
