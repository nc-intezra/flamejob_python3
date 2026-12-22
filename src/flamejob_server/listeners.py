"""The dashboard's own listeners. Port of ``web.rs``.

- ``[web].bind`` (9443): the dashboard over HTTP, or HTTPS with ``[web].tls_*``.
- ``[web].https_bind`` (443): the certificate uploaded in the dashboard's settings,
  started, replaced and stopped at runtime.

Neither is essential: a failure is logged and the API keeps running.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import socket
import ssl
from collections.abc import Iterator

import asyncpg
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse
from starlette.routing import Route

from .config import Config, parse_bind
from .crypto import Cipher

_log = logging.getLogger("flamejob.web")
_SHUTDOWN_SECS = 3


def dashboard_app(page: str) -> Starlette:
    async def index(_req: Request) -> HTMLResponse:
        return HTMLResponse(page)

    async def healthz(_req: Request) -> PlainTextResponse:
        return PlainTextResponse("ok")

    return Starlette(routes=[Route("/", index), Route("/healthz", healthz)])


class _Server(uvicorn.Server):
    """A secondary listener: the main server owns the process's signals."""

    @contextlib.contextmanager
    def capture_signals(self) -> Iterator[None]:
        yield


def _listen(bind: str) -> socket.socket:
    host, port = parse_bind(bind)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    # Naming the protocol makes asyncio set TCP_NODELAY; without it each reply waits ~40 ms.
    sock = socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
    except BaseException:
        sock.close()
        raise
    return sock


class Listener:
    """One running secondary server."""

    def __init__(self, app: Starlette, bind: str, tls: ssl.SSLContext | None) -> None:
        self._sock = _listen(bind)  # raises OSError/ValueError here, not in the task
        config = uvicorn.Config(
            app, lifespan="off", access_log=False, timeout_graceful_shutdown=_SHUTDOWN_SECS,
            log_config=None,
        )
        config.load()
        config.ssl = tls
        self._server = _Server(config)
        self._task = asyncio.create_task(self._server.serve(sockets=[self._sock]))

    @property
    def running(self) -> bool:
        return not self._task.done()

    async def stop(self) -> None:
        self._server.should_exit = True
        with contextlib.suppress(Exception):
            await self._task
        self._sock.close()


def start_dashboard(cfg: Config, page: str) -> Listener | None:
    web = cfg.web
    if not web.enabled:
        return None
    try:
        tls = None
        if web.tls_cert and web.tls_key:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_2
            tls.load_cert_chain(web.tls_cert, web.tls_key)
        elif web.tls_cert or web.tls_key:
            # Rust serves plain HTTP here, without a word.
            raise ValueError("[web] tls_cert and tls_key must be set together")
        listener = Listener(dashboard_app(page), web.bind, tls)
    except (OSError, ValueError) as exc:
        _log.error("dashboard not started on %s: %s", web.bind, exc)
        return None
    _log.info("dashboard listening on %s (%s)", web.bind, "https" if tls else "http")
    return listener


class SiteHttps:
    """Keeps the sitewide HTTPS listener in step with the stored settings."""

    def __init__(self, cfg: Config) -> None:
        self._bind = cfg.web.https_bind
        self._changed = asyncio.Event()
        self._listener: Listener | None = None

    @property
    def listening(self) -> bool:
        return self._listener is not None and self._listener.running

    def reload(self) -> None:
        """Apply the settings that were just saved."""
        self._changed.set()

    async def run(self, page: str, pool: asyncpg.Pool, cipher: Cipher) -> None:
        from .routes_settings import stored_context

        app = dashboard_app(page)
        try:
            while True:
                self._changed.clear()
                try:
                    tls = await stored_context(pool, cipher)
                    if tls is not None:
                        self._listener = Listener(app, self._bind, tls)
                        _log.info("dashboard HTTPS listening on %s", self._bind)
                except (OSError, ValueError, asyncpg.PostgresError) as exc:
                    _log.error(
                        "dashboard HTTPS on %s not started: %s "
                        "(port 443 needs root or CAP_NET_BIND_SERVICE)",
                        self._bind,
                        exc,
                    )
                await self._changed.wait()
                await self._stop()
        finally:
            await self._stop()

    async def _stop(self) -> None:
        listener, self._listener = self._listener, None
        if listener is not None:
            await listener.stop()
