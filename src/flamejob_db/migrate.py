"""Migration runner over the shared ``migrations/*.sql``.

Interoperates with ``sqlx migrate``: same ``_sqlx_migrations`` ledger, same SHA-384
checksum of the raw file bytes, same database-level advisory lock, and the same
refusals. A changed or unknown applied migration, or one that failed half-way, stops
the run rather than guessing, because the Rust server may share this database.

Migrations are immutable once shipped; the files are kept byte-for-byte.
"""

from __future__ import annotations

import hashlib
import re
import time
import zlib
from dataclasses import dataclass
from pathlib import Path

import asyncpg

_FILENAME = re.compile(r"^(\d+)_(.+)\.sql$")

_LEDGER_DDL = """
CREATE TABLE IF NOT EXISTS _sqlx_migrations (
    version BIGINT PRIMARY KEY,
    description TEXT NOT NULL,
    installed_on TIMESTAMPTZ NOT NULL DEFAULT now(),
    success BOOLEAN NOT NULL,
    checksum BYTEA NOT NULL,
    execution_time BIGINT NOT NULL
)
"""


@dataclass(frozen=True)
class Migration:
    version: int
    description: str
    sql: str
    checksum: bytes

    @property
    def name(self) -> str:
        return f"{self.version:04d}_{self.description.replace(' ', '_')}"


def load_migrations(directory: str | Path) -> list[Migration]:
    out: list[Migration] = []
    for path in sorted(Path(directory).glob("*.sql")):
        m = _FILENAME.match(path.name)
        if not m:
            continue
        raw = path.read_bytes()  # raw bytes: newline translation would change the hash
        out.append(
            Migration(
                version=int(m.group(1)),
                description=m.group(2).replace("_", " "),
                sql=raw.decode("utf-8"),
                checksum=hashlib.sha384(raw).digest(),
            )
        )
    out.sort(key=lambda mig: mig.version)
    return out


class MigrationError(RuntimeError):
    """The database's migration history does not match the shipped files."""


def default_dir() -> Path:
    """The migrations shipped with this install (package data, or the repo checkout)."""
    packaged = Path(__file__).resolve().parent / "migrations"
    return packaged if packaged.is_dir() else Path(__file__).resolve().parents[2] / "migrations"


def _lock_id(database: str) -> int:
    # sqlx's generate_lock_id, so a Rust and a Python server never migrate at once.
    return 0x3D32AD9E * zlib.crc32(database.encode())


async def applied_versions(conn: asyncpg.Connection) -> set[int]:
    await conn.execute(_LEDGER_DDL)
    rows = await conn.fetch("SELECT version FROM _sqlx_migrations WHERE success")
    return {int(r["version"]) for r in rows}


def _check_ledger(rows: list[asyncpg.Record], migrations: list[Migration]) -> set[int]:
    known = {m.version: m for m in migrations}
    for r in rows:
        version = int(r["version"])
        if not r["success"]:
            raise MigrationError(
                f"migration {version} is partially applied; fix it and remove its row from "
                "_sqlx_migrations"
            )
        mig = known.get(version)
        if mig is None:
            raise MigrationError(
                f"migration {version} was previously applied but is missing here "
                "(the database was migrated by a newer flamejob)"
            )
        if bytes(r["checksum"]) != mig.checksum:
            raise MigrationError(f"migration {version} was previously applied but was modified")
    return {int(r["version"]) for r in rows}


async def apply(pool: asyncpg.Pool, directory: str | Path | None = None) -> list[int]:
    """Verify the ledger, then apply any migration not in it. Returns versions applied."""
    migrations = load_migrations(directory if directory is not None else default_dir())
    if not migrations:
        raise MigrationError("no migration files found")
    applied: list[int] = []
    async with pool.acquire() as conn:
        lock = _lock_id(await conn.fetchval("SELECT current_database()"))
        await conn.execute("SELECT pg_advisory_lock($1)", lock)
        try:
            await conn.execute(_LEDGER_DDL)
            rows = await conn.fetch(
                "SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version"
            )
            done = _check_ledger(rows, migrations)
            for mig in migrations:
                if mig.version in done:
                    continue
                started = time.perf_counter_ns()
                async with conn.transaction():
                    await conn.execute(mig.sql)
                    await conn.execute(
                        "INSERT INTO _sqlx_migrations "
                        "(version, description, success, checksum, execution_time) "
                        "VALUES ($1, $2, true, $3, $4)",
                        mig.version,
                        mig.description,
                        mig.checksum,
                        time.perf_counter_ns() - started,
                    )
                applied.append(mig.version)
        finally:
            await conn.execute("SELECT pg_advisory_unlock($1)", lock)
    return applied
