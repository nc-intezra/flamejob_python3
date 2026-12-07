"""Migration-runner tests.

The pure test (no DB) confirms the shipped migrations load in ascending order.
The ``postgres``-marked test applies them to a live database and re-runs
idempotently; it is skipped unless ``FLAMEJOB_TEST_DSN`` is set (CI wires this to
a Postgres service).

NOTE — the 0013 gap. The port tracks an older Rust baseline (v2.2.0) and has
mirrored migrations 0001-0012. Rust's 0013 (``0013_current_devices_agent``, the
v2.4.0 cloud-autoscaler era) has not yet been ported. The v2.7.0 re-run/fan-out
mirror adds 0014 (job lineage) and 0015 (speculative chunks) **byte-for-byte from
the Rust repo** (keeping the files identical is the invariant that lets the Python
server run against the same Postgres), which leaves a numbering gap at 0013 until
the v2.4.0 port lands. The sqlx-ledger-aware runner applies by version ascending
and tolerates the gap; 0014/0015 touch only ``jobs``/``tasks`` (no dependency on
0013's schema). This set is therefore asserted explicitly, not as a contiguous
range.
"""

from __future__ import annotations

import os
import uuid

import asyncpg
import pytest

from flamejob_db import apply, load_migrations
from flamejob_db.pool import create_pool
from helpers import MIGRATIONS_DIR as _MIGRATIONS
from helpers import swap_db as _swap_db

# 0001..0012 then 0014, 0015 (0013 not yet ported — see the module docstring).
_EXPECTED_VERSIONS = [*range(1, 13), 14, 15]


def test_migrations_load_in_order() -> None:
    migs = load_migrations(_MIGRATIONS)
    versions = [m.version for m in migs]
    assert versions == _EXPECTED_VERSIONS
    assert versions == sorted(versions)  # strictly ascending
    assert migs[0].description == "init"
    assert all(m.checksum for m in migs)


@pytest.mark.postgres
async def test_apply_is_idempotent_and_ledger_aware() -> None:
    dsn = os.environ.get("FLAMEJOB_TEST_DSN")
    if not dsn:
        pytest.skip("FLAMEJOB_TEST_DSN not set")

    # Run against a fresh throwaway database so the test is re-runnable and the
    # "fresh apply" assertion holds regardless of prior state.
    testdb = f"flamejob_mig_{uuid.uuid4().hex[:12]}"
    admin = await asyncpg.connect(dsn=_swap_db(dsn, "postgres"))
    await admin.execute(f'CREATE DATABASE "{testdb}"')
    await admin.close()

    pool = await create_pool(_swap_db(dsn, testdb))
    try:
        first = await apply(pool, _MIGRATIONS)
        assert first == _EXPECTED_VERSIONS  # fresh DB: all applied in order
        second = await apply(pool, _MIGRATIONS)
        assert second == []  # ledger-aware: nothing re-applied
        async with pool.acquire() as conn:
            n = await conn.fetchval("SELECT count(*) FROM _sqlx_migrations WHERE success")
            assert n == len(_EXPECTED_VERSIONS)
    finally:
        await pool.close()
        admin = await asyncpg.connect(dsn=_swap_db(dsn, "postgres"))
        await admin.execute(f'DROP DATABASE IF EXISTS "{testdb}"')
        await admin.close()
