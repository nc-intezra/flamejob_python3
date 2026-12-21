from __future__ import annotations

import json
import os
import uuid
from collections.abc import AsyncIterator
from pathlib import Path

import asyncpg
import pytest

# The machine's own configuration must not leak into the tests.
os.environ["FLAMEJOB_CONFIG"] = "/nonexistent"

from flamejob_db import apply
from flamejob_server.config import AuthCfg, Config
from helpers import swap_db

_FIXTURES = Path(__file__).resolve().parents[1] / "interop" / "fixtures" / "rust_fixtures.json"
_DEFAULT_RUST_BIN = (
    Path(__file__).resolve().parents[1]
    / "interop"
    / "rust-fixture"
    / "target"
    / "release"
    / "gen-fixtures"
)


@pytest.fixture(scope="session")
def rust_fixtures() -> dict:
    if not _FIXTURES.is_file():
        pytest.skip(f"rust fixtures not generated at {_FIXTURES}")
    return json.loads(_FIXTURES.read_text())


@pytest.fixture
def config_with_secret():
    def _make(secret: str) -> Config:
        # init values win over env/TOML, so the test secret is deterministic.
        return Config(auth=AuthCfg(jwt_secret=secret, token_ttl_hours=1))

    return _make


@pytest.fixture(scope="session")
def rust_verifier() -> str:
    path = os.environ.get("FLAMEJOB_RUST_BIN", str(_DEFAULT_RUST_BIN))
    if not Path(path).is_file():
        pytest.skip(f"rust verifier binary not available at {path}")
    return path


@pytest.fixture
async def pg_dsn() -> AsyncIterator[str]:
    """A throwaway, migrated database."""
    dsn = os.environ.get("FLAMEJOB_TEST_DSN")
    if not dsn:
        pytest.skip("FLAMEJOB_TEST_DSN not set")
    name = f"flamejob_t_{uuid.uuid4().hex[:12]}"
    admin = await asyncpg.connect(dsn=swap_db(dsn, "postgres"))
    await admin.execute(f'CREATE DATABASE "{name}"')
    try:
        async with asyncpg.create_pool(dsn=swap_db(dsn, name), min_size=1) as pool:
            await apply(pool)
        yield swap_db(dsn, name)
    finally:
        await admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        await admin.close()
