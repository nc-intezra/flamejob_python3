"""HTTP error model → RFC 7807 problem+json. Port of ``error.rs``.

Mirrors ``AppError::parts()``: status, slug title and type URI. **FJ-015**: internal/driver
error text is logged server-side with a correlation id and never returned to the
client — the 500 body is generic.
"""

from __future__ import annotations

import logging
import uuid

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

from flamejob_api.schemas import Problem

log = logging.getLogger("flamejob.error")



class AppError(Exception):
    status: int = 500
    title: str = "internal"

    def __init__(self, detail: str | None = None) -> None:
        super().__init__(detail or self.title)
        self.detail = detail


class BadRequest(AppError):
    status, title = 400, "bad_request"


class Unauthorized(AppError):
    status, title = 401, "unauthorized"


class Forbidden(AppError):
    status, title = 403, "forbidden"


class NotFound(AppError):
    status, title = 404, "not_found"


class Conflict(AppError):
    status, title = 409, "conflict"


class TooManyRequests(AppError):
    status, title = 429, "too_many_requests"


class InsufficientStorage(AppError):
    status, title = 507, "insufficient_storage"


class Internal(AppError):
    status, title = 500, "internal"


class ApiResponse(JSONResponse):
    """An endpoint that returns nothing sends an empty body, not ``null``."""

    def render(self, content: object) -> bytes:
        return b"" if content is None else super().render(content)


def _problem(status: int, title: str, detail: str | None) -> JSONResponse:
    # The Rust contract: a slug title under https://flamejob/errors/, plain JSON.
    body = Problem(
        type_uri=f"https://flamejob/errors/{title}", title=title, status=status, detail=detail
    )
    return JSONResponse(
        status_code=status,
        content=body.model_dump(mode="json", by_alias=True),
    )


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app_error(_req: Request, exc: AppError) -> JSONResponse:
        # Internal errors never leak their detail to the client (FJ-015).
        if exc.status >= 500:
            cid = uuid.uuid4().hex[:12]
            log.error("internal error [%s]: %s", cid, exc.detail or exc)
            return _problem(exc.status, exc.title, f"internal error (ref {cid})")
        return _problem(exc.status, exc.title, exc.detail)

    @app.exception_handler(HTTPException)
    async def _http(_req: Request, exc: HTTPException) -> JSONResponse:
        # Unknown route, wrong method: the framework's own errors, in our shape.
        slug = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "error")
        response = _problem(exc.status_code, slug, str(exc.detail))
        response.headers.update(exc.headers or {})
        return response

    @app.exception_handler(RequestValidationError)
    async def _validation(_req: Request, exc: RequestValidationError) -> JSONResponse:
        where = "; ".join(
            f"{'.'.join(str(p) for p in e['loc'][1:]) or e['loc'][0]}: {e['msg']}"
            for e in exc.errors()[:5]
        )
        return _problem(422, "unprocessable_entity", f"request validation failed ({where})")

    @app.exception_handler(Exception)
    async def _unhandled(_req: Request, exc: Exception) -> JSONResponse:
        cid = uuid.uuid4().hex[:12]
        log.exception("unhandled error [%s]", cid)
        return _problem(500, "internal", f"internal error (ref {cid})")
