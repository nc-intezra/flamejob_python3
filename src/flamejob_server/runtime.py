"""The control plane's single leader.

The scheduler, agent hub, telemetry collector and cloud autoscaler are stateful and
in-process: exactly one process may run them against a database, or jobs dispatch
twice. A Postgres session-level advisory lock picks that process. The others serve the
REST API, refuse agents, and take over if the leader's lock goes away.

The Rust server (through v2.7.3) does not take this lock, so never run a Rust and a
Python scheduler against one database at the same time.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
from collections.abc import Awaitable, Callable
from typing import Protocol

import asyncpg

from .config import Config

_log = logging.getLogger("flamejob.runtime")

# Stable signed 64-bit advisory-lock key for "the flamejob scheduler".
_LOCK_KEY = int.from_bytes(
    hashlib.blake2b(b"flamejob.scheduler", digest_size=8).digest(), "big", signed=True
)
_RETRY_SECS = 5.0
_HEALTH_TIMEOUT_SECS = 5.0


class Service(Protocol):
    """Something only the leader runs."""

    def start(self) -> None: ...
    async def stop(self) -> None: ...


class Leader:
    """Competes for the lock; runs the services while it holds it."""

    def __init__(
        self,
        cfg: Config,
        services: Callable[[], list[Service]],
        on_lost: Callable[[], Awaitable[None]] | None = None,
        retry_secs: float = _RETRY_SECS,
    ) -> None:
        self._cfg = cfg
        self._factory = services
        self._on_lost = on_lost
        self._retry_secs = retry_secs
        self._conn: asyncpg.Connection | None = None
        self._running: list[Service] = []
        self._task: asyncio.Task[None] | None = None

    @property
    def active(self) -> bool:
        return self._conn is not None

    async def start(self) -> None:
        if not self._cfg.scheduler.enabled:
            _log.info("scheduler disabled by config; serving API-only")
            return
        if not await self._try_lead():
            _log.warning("another process holds the scheduler lock; standing by")
        self._task = asyncio.create_task(self._watch())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
        await self._step_down()

    async def _try_lead(self) -> bool:
        # Its own connection: the lock lives exactly as long as this session.
        conn = await asyncpg.connect(dsn=self._cfg.database.dsn)
        try:
            won = await conn.fetchval("SELECT pg_try_advisory_lock($1)", _LOCK_KEY)
        except BaseException:
            await conn.close()
            raise
        if not won:
            await conn.close()
            return False
        self._conn = conn
        self._running = self._factory()
        for service in self._running:
            service.start()
        _log.info("scheduler started (this process is the leader)")
        return True

    async def _step_down(self) -> None:
        for service in reversed(self._running):
            try:
                await service.stop()
            except Exception:
                _log.exception("stopping %s failed", type(service).__name__)
        self._running = []
        conn, self._conn = self._conn, None
        if conn is not None and not conn.is_closed():
            with contextlib.suppress(Exception):
                await conn.close(timeout=_HEALTH_TIMEOUT_SECS)  # releases the lock

    async def _healthy(self) -> bool:
        assert self._conn is not None  # noqa: S101  only called while leading
        try:
            await self._conn.fetchval("SELECT 1", timeout=_HEALTH_TIMEOUT_SECS)
            return True
        except Exception:
            return False

    async def _watch(self) -> None:
        while True:
            await asyncio.sleep(self._retry_secs)
            try:
                if self.active:
                    if await self._healthy():
                        continue
                    # The session is gone and so is the lock: another process may
                    # already lead. Stop first, then compete again.
                    _log.error("lost the scheduler lock; stepping down")
                    await self._step_down()
                    if self._on_lost is not None:
                        await self._on_lost()
                await self._try_lead()
            except Exception:
                _log.warning("scheduler lock attempt failed; retrying", exc_info=True)


class PeriodicTask:
    """Runs ``tick`` every ``interval`` seconds until stopped; a failed tick is logged."""

    def __init__(self, name: str, interval: float, tick: Callable[[], Awaitable[None]]) -> None:
        self._name = name
        self._interval = interval
        self._tick = tick
        self._task: asyncio.Task[None] | None = None

    def start(self) -> None:
        self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    async def _run(self) -> None:
        while True:
            try:
                await self._tick()
            except Exception:
                _log.warning("%s failed", self._name, exc_info=True)
            await asyncio.sleep(self._interval)
