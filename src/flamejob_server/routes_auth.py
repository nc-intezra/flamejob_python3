"""Auth endpoints.

Reads: /auth/me, GET /auth/api-keys, /auth/capabilities.
Writes: POST /auth/api-keys, DELETE /auth/api-keys/{id} — a user manages only
their own keys (scoped by ``user_id`` on every statement). Mutations audited.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from uuid import UUID

import asyncpg
from fastapi import APIRouter, Depends, Request

from flamejob_api.schemas import (
    ApiKeyCreate,
    ApiKeyCreated,
    ApiKeyView,
    LoginRequest,
    LoginResponse,
    MeResponse,
)
from flamejob_core import Role

from . import queries
from .audit import audit
from .auth import (
    AuthUser,
    generate_api_key,
    hash_password,
    issue_token,
    verify_password,
)
from .config import Config
from .crypto import Cipher
from .deps import current_user, get_cipher, get_config, get_pool
from .directory.login import try_directory_login
from .errors import AppError, BadRequest, NotFound, TooManyRequests, Unauthorized
from .ratelimit import LoginThrottle

router = APIRouter(tags=["auth"])


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    return hash_password("no such user")


async def _login(
    pool: asyncpg.Pool, cipher: Cipher, username: str, password: str
) -> tuple[UUID, str, list[Role]]:
    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            "SELECT id, password_hash FROM users WHERE username = $1 AND NOT disabled", username
        )
    stored = row["password_hash"] if row is not None else None
    # Always verify something, so timing doesn't reveal which names exist. Off the
    # event loop: argon2 is slow on purpose.
    ok = await asyncio.to_thread(verify_password, password, stored or _dummy_hash())
    if ok and stored is not None:
        async with pool.acquire() as conn:
            return row["id"], username, await queries.load_roles_for(conn, row["id"])
    found = await try_directory_login(pool, cipher, username, password)
    if found is None:
        raise Unauthorized("invalid credentials")
    return found


@router.post("/auth/login")
async def login(
    body: LoginRequest,
    request: Request,
    pool: asyncpg.Pool = Depends(get_pool),
    cfg: Config = Depends(get_config),
    cipher: Cipher = Depends(get_cipher),
) -> LoginResponse:
    """Local account first, then the directory if it is enabled."""
    throttle: LoginThrottle = request.app.state.login_throttle
    client = request.client.host if request.client is not None else "-"
    if throttle.blocked(client, body.username):
        raise TooManyRequests("too many failed logins; try again in a few minutes")
    try:
        user_id, username, roles = await _login(pool, cipher, body.username, body.password)
    except AppError:
        throttle.failed(client, body.username)
        raise
    throttle.succeeded(client, body.username)
    token, expires_at = issue_token(cfg, user_id, username, roles)
    return LoginResponse(token=token, expires_at=expires_at, roles=roles)


@router.get("/auth/me")
async def me(user: AuthUser = Depends(current_user)) -> MeResponse:
    return MeResponse(id=user.id, username=user.username, roles=user.roles)


@router.get("/auth/api-keys")
async def list_api_keys(
    user: AuthUser = Depends(current_user),
    pool: asyncpg.Pool = Depends(get_pool),
) -> list[ApiKeyView]:
    async with pool.acquire() as conn:
        return await queries.list_api_keys(conn, user.id)


@router.post("/auth/api-keys")
async def create_api_key(
    body: ApiKeyCreate,
    user: AuthUser = Depends(current_user),
    pool: asyncpg.Pool = Depends(get_pool),
) -> ApiKeyCreated:
    name = body.name.strip()
    if not name:
        raise BadRequest("key name is required")
    # Default 1-year lifetime; 0 or negative means it never expires (Rust parity).
    days = body.expires_in_days if body.expires_in_days is not None else 365
    expires_at = datetime.now(timezone.utc) + timedelta(days=days) if days > 0 else None
    secret, prefix, key_hash = generate_api_key()
    async with pool.acquire() as conn:
        key_id = await conn.fetchval(
            "INSERT INTO api_keys (user_id, name, prefix, key_hash, expires_at) "
            "VALUES ($1,$2,$3,$4,$5) RETURNING id",
            user.id,
            name,
            prefix,
            key_hash,
            expires_at,
        )
    await audit(pool, user.id, "apikey.create", "api_key", str(key_id))
    return ApiKeyCreated(id=key_id, name=name, prefix=prefix, key=secret, expires_at=expires_at)


@router.delete("/auth/api-keys/{key_id}", status_code=204)
async def revoke_api_key(
    key_id: UUID,
    user: AuthUser = Depends(current_user),
    pool: asyncpg.Pool = Depends(get_pool),
) -> None:
    async with pool.acquire() as conn:
        res = await conn.execute(
            "UPDATE api_keys SET revoked = true "
            "WHERE id = $1 AND user_id = $2 AND NOT revoked",
            key_id,
            user.id,
        )
    if res.endswith("0"):
        raise NotFound("api key not found")
    await audit(pool, user.id, "apikey.revoke", "api_key", str(key_id))


@router.get("/auth/capabilities")
async def capabilities() -> dict[str, list[str]]:
    """The role→capability map, single-sourced from the domain model.

    Lets the dashboard derive ROLE_CAPS from the server instead of hand-mirroring
    model.rs (plan §7). Public: it is static policy, not user data.
    """
    return {role.value: [c.value for c in role.capabilities] for role in Role}
