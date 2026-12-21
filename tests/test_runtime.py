"""Exactly one process leads per database, and leadership moves when it is lost."""

from __future__ import annotations

import asyncio
from pathlib import Path

import asyncpg
import pytest

from flamejob_server.config import AuthCfg, Config, DatabaseCfg, HashcatCfg, SchedulerCfg
from flamejob_server.runtime import _LOCK_KEY, Leader

pytestmark = pytest.mark.postgres


class _Probe:
    """Counts how many copies of the leader-only service are running."""

    running = 0

    def start(self) -> None:
        _Probe.running += 1

    async def stop(self) -> None:
        _Probe.running -= 1


def _leader(dsn: str, tmp: Path, enabled: bool = True) -> Leader:
    _Probe.running = 0
    cfg = Config(
        database=DatabaseCfg(dsn=dsn),
        auth=AuthCfg(jwt_secret="runtime-secret-0123456789abcdef0123"),
        hashcat=HashcatCfg(data_dir=str(tmp)),
        scheduler=SchedulerCfg(enabled=enabled),
    )
    return Leader(cfg, lambda: [_Probe()], retry_secs=0.05)


async def _until(cond: object) -> None:
    async with asyncio.timeout(5) if hasattr(asyncio, "timeout") else _Null():
        while not cond():  # type: ignore[operator]
            await asyncio.sleep(0.02)


class _Null:
    async def __aenter__(self) -> None: ...
    async def __aexit__(self, *a: object) -> None: ...


async def test_one_leader_and_takeover_on_exit(pg_dsn: str, tmp_path: Path) -> None:
    first, second = _leader(pg_dsn, tmp_path), _leader(pg_dsn, tmp_path)
    await first.start()
    await second.start()
    try:
        assert first.active and not second.active and _Probe.running == 1
        await first.stop()
        await _until(lambda: second.active)
        assert _Probe.running == 1
    finally:
        await first.stop()
        await second.stop()
    assert _Probe.running == 0


async def test_losing_the_lock_session_stops_the_brain(pg_dsn: str, tmp_path: Path) -> None:
    leader = _leader(pg_dsn, tmp_path)
    await leader.start()
    admin = await asyncpg.connect(pg_dsn)
    try:
        holder = "SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND granted LIMIT 1"
        old = await admin.fetchval(holder)
        await admin.execute("SELECT pg_terminate_backend($1)", old)
        # It steps down, then wins the lock again on a new session.
        for _ in range(200):
            if (now := await admin.fetchval(holder)) not in (None, old):
                break
            await asyncio.sleep(0.02)
        assert now not in (None, old)
        await _until(lambda: leader.active)
        assert _Probe.running == 1
    finally:
        await admin.close()
        await leader.stop()


async def test_disabled_scheduler_never_takes_the_lock(pg_dsn: str, tmp_path: Path) -> None:
    leader = _leader(pg_dsn, tmp_path, enabled=False)
    await leader.start()
    conn = await asyncpg.connect(pg_dsn)
    try:
        assert not leader.active and _Probe.running == 0
        assert await conn.fetchval("SELECT pg_try_advisory_lock($1)", _LOCK_KEY)
    finally:
        await conn.close()
        await leader.stop()
