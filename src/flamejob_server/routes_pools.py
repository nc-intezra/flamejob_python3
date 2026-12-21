"""Agent pool administration (ManageAgents). Port of the ``pools.rs`` handlers."""

from __future__ import annotations

from uuid import UUID

import asyncpg
from fastapi import APIRouter, Depends

from flamejob_api.schemas import PoolCreate, PoolMemberUpdate, PoolView
from flamejob_core import Capability

from .audit import audit
from .auth import AuthUser
from .deps import get_pool, require
from .errors import BadRequest

router = APIRouter(tags=["directory"])
_manage_agents = require(Capability.MANAGE_AGENTS)


@router.get("/admin/pools")
async def list_pools(
    _user: AuthUser = Depends(_manage_agents), pool: asyncpg.Pool = Depends(get_pool)
) -> list[PoolView]:
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            "SELECT p.id, p.name, p.created_at, "
            "COALESCE(array_agg(m.agent_id) FILTER (WHERE m.agent_id IS NOT NULL), '{}') "
            "AS agent_ids FROM agent_pools p LEFT JOIN agent_pool_members m ON m.pool_id = p.id "
            "GROUP BY p.id ORDER BY p.name"
        )
    return [PoolView(**dict(r)) for r in rows]


@router.post("/admin/pools")
async def create_pool(
    body: PoolCreate,
    user: AuthUser = Depends(_manage_agents),
    pool: asyncpg.Pool = Depends(get_pool),
) -> PoolView:
    name = body.name.strip()
    if not name:
        raise BadRequest("pool name is required")
    async with pool.acquire() as conn:
        try:
            row = await conn.fetchrow(
                "INSERT INTO agent_pools (name, created_by) VALUES ($1, $2) "
                "RETURNING id, created_at",
                name,
                user.id,
            )
        except asyncpg.UniqueViolationError as exc:
            raise BadRequest(f"a pool named '{name}' already exists") from exc
    await audit(pool, user.id, "pool.create", "pool", str(row["id"]), detail={"name": name})
    return PoolView(id=row["id"], name=name, agent_ids=[], created_at=row["created_at"])


@router.delete("/admin/pools/{pool_id}")
async def delete_pool(
    pool_id: UUID,
    user: AuthUser = Depends(_manage_agents),
    pool: asyncpg.Pool = Depends(get_pool),
) -> dict[str, bool]:
    async with pool.acquire() as conn:
        await conn.execute("DELETE FROM agent_pools WHERE id = $1", pool_id)
    await audit(pool, user.id, "pool.delete", "pool", str(pool_id))
    return {"deleted": True}


@router.post("/admin/pools/{pool_id}/members")
async def add_pool_member(
    pool_id: UUID,
    body: PoolMemberUpdate,
    user: AuthUser = Depends(_manage_agents),
    pool: asyncpg.Pool = Depends(get_pool),
) -> dict[str, bool]:
    async with pool.acquire() as conn:
        try:
            await conn.execute(
                "INSERT INTO agent_pool_members (pool_id, agent_id) VALUES ($1, $2) "
                "ON CONFLICT DO NOTHING",
                pool_id,
                body.agent_id,
            )
        except asyncpg.ForeignKeyViolationError as exc:
            raise BadRequest("unknown pool or agent") from exc
    await audit(
        pool, user.id, "pool.member.add", "pool", str(pool_id), detail={"agent": str(body.agent_id)}
    )
    return {"added": True}


@router.delete("/admin/pools/{pool_id}/members/{agent_id}")
async def remove_pool_member(
    pool_id: UUID,
    agent_id: UUID,
    user: AuthUser = Depends(_manage_agents),
    pool: asyncpg.Pool = Depends(get_pool),
) -> dict[str, bool]:
    async with pool.acquire() as conn:
        await conn.execute(
            "DELETE FROM agent_pool_members WHERE pool_id = $1 AND agent_id = $2",
            pool_id,
            agent_id,
        )
    await audit(
        pool, user.id, "pool.member.remove", "pool", str(pool_id), detail={"agent": str(agent_id)}
    )
    return {"removed": True}
