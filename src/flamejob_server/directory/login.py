"""The directory step of ``POST /auth/login``."""

from __future__ import annotations

from uuid import UUID

import asyncpg

from flamejob_core import Role

from ..audit import audit
from ..crypto import Cipher
from ..errors import Conflict, Forbidden, Unauthorized
from . import client
from .store import (
    REFUSE_DISABLED,
    ExistingUser,
    ShadowRefused,
    load_config,
    load_role_map,
    resolve_roles,
    shadow_user,
)

_USER = "SELECT id, source, external_sid, disabled FROM users WHERE "


async def try_directory_login(
    pool: asyncpg.Pool, cipher: Cipher, username: str, password: str
) -> tuple[UUID, str, list[Role]] | None:
    """(id, stored username, roles) for a verified login; None when directory auth is
    off. Raises on any refusal."""

    async def log(outcome: str, detail: str, actor: UUID | None = None) -> None:
        await audit(
            pool, actor, "directory.login", "directory", outcome=outcome, detail={"detail": detail}
        )

    async with pool.acquire() as conn:
        cfg = await load_config(conn)
        role_map = await load_role_map(conn) if cfg.enabled else []
    if not cfg.enabled:
        return None
    try:
        user = await client.authenticate(cfg, cipher, username, password)
    except client.Unreachable as exc:
        await log("unreachable", str(exc))
        raise Unauthorized("directory unreachable") from exc
    except client.DirectoryError as exc:
        await log("denied", str(exc))
        raise Unauthorized("invalid credentials") from exc

    roles = resolve_roles(user.group_sids, role_map, cfg.default_role)
    if not roles:
        await log("denied", "no mapped role (default deny)")
        raise Forbidden("your directory groups grant no flamejob role")

    def existing(r: asyncpg.Record | None) -> ExistingUser | None:
        return ExistingUser(**dict(r)) if r is not None else None

    async with pool.acquire() as conn, conn.transaction():
        by_sid = existing(
            await conn.fetchrow(_USER + "external_sid = $1 FOR UPDATE", user.sid)
        )
        by_name = existing(await conn.fetchrow(_USER + "username = $1 FOR UPDATE", username))
        refused: str | None = None
        user_id: UUID | None = None
        try:
            user_id = shadow_user(user.sid, by_sid, by_name)
        except ShadowRefused as exc:
            refused = str(exc)
        if refused is None and user_id is None:
            user_id = await conn.fetchval(
                "INSERT INTO users (username, source, external_sid, disabled) "
                "VALUES ($1, 'directory', $2, false) ON CONFLICT DO NOTHING RETURNING id",
                username,
                user.sid,
            )
        if user_id is not None:
            stored: str = await conn.fetchval("SELECT username FROM users WHERE id = $1", user_id)
            await conn.execute("DELETE FROM user_roles WHERE user_id = $1", user_id)
            await conn.executemany(
                "INSERT INTO user_roles (user_id, role) VALUES ($1, $2::role)",
                [(user_id, r.value) for r in roles],
            )
            await conn.execute("DELETE FROM user_dir_groups WHERE user_id = $1", user_id)
            await conn.executemany(
                "INSERT INTO user_dir_groups (user_id, group_sid) VALUES ($1, $2) "
                "ON CONFLICT DO NOTHING",
                [(user_id, sid) for sid in user.group_sids],
            )
    if refused is not None:
        found = by_name or by_sid
        await log(
            "denied",
            f"login '{username}' sid {user.sid or 'none'} "
            f"(existing user {found.id if found else '-'}): {refused}",
        )
        raise Forbidden(
            "your flamejob account is disabled; ask an administrator"
            if refused == REFUSE_DISABLED
            else "this login name cannot be used for directory sign-in; ask an administrator"
        )
    if user_id is None:
        await log("denied", f"login '{username}': concurrent account creation")
        raise Conflict("account is being created by another login; try again")
    await log("ok", f"roles={[r.value for r in roles]}", user_id)
    return user_id, stored, roles
