"""Cracked-result ingest. Port of ``agent.rs::import_cracked``.

Resolves the task's hashlist, writes each plaintext **AES-GCM encrypted** into
the matching uncracked `hashes` row, then recomputes `hashlists.cracked`.
"""

from __future__ import annotations

from uuid import UUID

import asyncpg

from flamejob_api.agent import CrackedItem

from .crypto import Cipher

_STORE = (
    "UPDATE hashes SET plain = $1, cracked_at = now() "
    "WHERE hashlist_id = $2 AND hash = $3 AND plain IS NULL"
)
# hashcat prints hex digests in lower case whatever case they were uploaded in; an
# exact match alone (all that Rust does) would lose the crack of an upper-case one.
_STORE_ANY_CASE = (
    "UPDATE hashes SET plain = $1, cracked_at = now() "
    "WHERE hashlist_id = $2 AND lower(hash) = lower($3) AND plain IS NULL "
    "AND NOT EXISTS (SELECT 1 FROM hashes WHERE hashlist_id = $2 AND hash = $3)"
)


async def store_plains(
    pool: asyncpg.Pool, cipher: Cipher, hashlist_id: UUID, pairs: list[tuple[str, str]]
) -> list[str]:
    """Save cracked (hash, plain) pairs, encrypted. Returns the hashes that were new."""
    new: list[str] = []
    async with pool.acquire() as conn, conn.transaction():
        for h, plain in pairs:
            blob = cipher.encrypt(plain.encode())
            res = await conn.execute(_STORE, blob, hashlist_id, h)
            if res == "UPDATE 0":
                res = await conn.execute(_STORE_ANY_CASE, blob, hashlist_id, h)
            if res != "UPDATE 0":
                new.append(h)
        await conn.execute(
            "UPDATE hashlists SET cracked = (SELECT count(*) FROM hashes "
            "WHERE hashlist_id = $1 AND plain IS NOT NULL) WHERE id = $1",
            hashlist_id,
        )
    return new


async def import_cracked(
    pool: asyncpg.Pool, cipher: Cipher, task_id: UUID, items: list[CrackedItem]
) -> tuple[UUID, list[str]] | None:
    """Save the cracks an agent reported. Returns (hashlist, newly cracked hashes)."""
    async with pool.acquire() as conn:
        hashlist_id = await conn.fetchval(
            "SELECT j.hashlist_id FROM jobs j JOIN tasks t ON t.job_id = j.id WHERE t.id = $1",
            task_id,
        )
    if hashlist_id is None:
        return None
    pairs = [(i.hash, i.plain) for i in items]
    return hashlist_id, await store_plains(pool, cipher, hashlist_id, pairs)
