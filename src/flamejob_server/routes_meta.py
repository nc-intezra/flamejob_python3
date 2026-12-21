"""Health, metrics, API docs, the event stream and cloud status."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from functools import lru_cache
from pathlib import Path

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response, StreamingResponse

from flamejob_api.schemas import CloudStatusView
from flamejob_core import Capability

from .auth import AuthUser
from .config import Config
from .deps import get_config, require
from .events import EventBus

router = APIRouter()
_WEB = Path(__file__).resolve().parent / "web"
_KEEPALIVE_SECS = 15.0


@lru_cache(maxsize=4)
def _asset(name: str) -> str:
    return (_WEB / name).read_text(encoding="utf-8")


@router.get("/healthz", tags=["meta"], response_class=PlainTextResponse)
async def healthz() -> str:
    return "ok"


@router.get("/metrics", tags=["meta"], response_class=PlainTextResponse)
async def metrics(request: Request) -> Response:
    return Response(
        request.app.state.metrics.render(), media_type="text/plain; version=0.0.4; charset=utf-8"
    )


@router.get("/docs", include_in_schema=False, response_class=HTMLResponse)
async def api_docs() -> str:
    return _asset("docs.html")


@router.get("/docs/rapidoc.js", include_in_schema=False)
async def rapidoc_js() -> Response:
    """RapiDoc is vendored so ``/docs`` works without internet access."""
    return Response(
        _asset("vendor/rapidoc-9.3.4.min.js"),
        media_type="text/javascript; charset=utf-8",
        headers={"cache-control": "public, max-age=86400", "x-content-type-options": "nosniff"},
    )


async def _event_stream(bus: EventBus) -> AsyncIterator[str]:
    with bus.subscribe() as q:
        yield ":\n\n"  # commits the response headers at once
        while True:
            try:
                ev = await asyncio.wait_for(q.get(), _KEEPALIVE_SECS)
            except asyncio.TimeoutError:
                yield ":\n\n"
                continue
            yield f"event: {ev.type}\ndata: {ev.model_dump_json()}\n\n"


@router.get("/events", tags=["meta"])
async def events(
    request: Request, _user: AuthUser = Depends(require(Capability.VIEW_JOBS))
) -> StreamingResponse:
    return StreamingResponse(
        _event_stream(request.app.state.events),
        media_type="text/event-stream",
        headers={"cache-control": "no-cache"},
    )


@router.get("/cloud/status", tags=["cloud"])
async def cloud_status(
    request: Request,
    _user: AuthUser = Depends(require(Capability.MANAGE_CLOUD)),
    cfg: Config = Depends(get_config),
) -> CloudStatusView:
    status = request.app.state.cloud_status
    return CloudStatusView(
        enabled=cfg.cloud.enabled,
        poll_secs=cfg.cloud.poll_secs,
        pools=[status[p.name] for p in cfg.cloud.pools if p.name in status],
    )
