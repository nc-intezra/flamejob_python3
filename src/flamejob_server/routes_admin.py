"""Admin endpoints: POST /admin/users (ManageUsers).

FJ-005: only a superadmin may grant superadmin; an admin may grant the other roles
(the rule Rust adopted in v2.7.2). A refused grant is audited too.
"""

from __future__ import annotations

import asyncio
from uuid import uuid4

import asyncpg
from fastapi import APIRouter, Depends, status

from flamejob_api.schemas import UserCreate
from flamejob_core import Capability, can_grant_role

from .audit import audit
from .auth import AuthUser, hash_password
from .deps import get_pool, require
from .errors import BadRequest, Forbidden

router = APIRouter(tags=["admin"])
_manage_users = require(Capability.MANAGE_USERS)

@router.post("/admin/users", status_code=status.HTTP_201_CREATED)
async def create_user(
    body: UserCreate,
    user: AuthUser = Depends(_manage_users),
    pool: asyncpg.Pool = Depends(get_pool),
) -> None:
    username = body.username.strip()
    if not username:
        raise BadRequest("username is required")

    denied = next((r for r in body.roles if not can_grant_role(user.roles, r)), None)
    if denied is not None:
        await audit(
            pool,
            user.id,
            "user.create",
            "user",
            username,
            outcome="denied",
            detail={"reason": "role grant above caller's authority", "role": denied.value},
        )
        raise Forbidden("only a superadmin can grant the superadmin role")

    user_id = uuid4()
    pw_hash = await asyncio.to_thread(hash_password, body.password)
    async with pool.acquire() as conn, conn.transaction():
        try:
            await conn.execute(
                "INSERT INTO users (id, username, source, password_hash) "
                "VALUES ($1,$2,'local',$3)",
                user_id,
                username,
                pw_hash,
            )
        except asyncpg.UniqueViolationError as exc:
            raise BadRequest("username already exists") from exc
        for role in dict.fromkeys(body.roles):
            await conn.execute(
                "INSERT INTO user_roles (user_id, role) VALUES ($1, $2::role)",
                user_id,
                role.value,
            )
    await audit(
        pool,
        user.id,
        "user.create",
        "user",
        str(user_id),
        detail={"username": username, "roles": [r.value for r in body.roles]},
    )
