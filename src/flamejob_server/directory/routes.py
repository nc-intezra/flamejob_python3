"""Directory administration (``/admin/directory/*``). Port of ``directory/routes.rs``."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import asyncpg
from fastapi import APIRouter, Depends

from flamejob_api.schemas import (
    DirectoryConfigUpdate,
    DirectoryConfigView,
    DirectoryGrantEntry,
    DirectoryRoleMapEntry,
    DirectoryTestLoginRequest,
    DirectoryTestLoginResult,
    DirectoryTestRequest,
    DirectoryTestResult,
    GroupQuotaEntry,
)
from flamejob_core import Capability

from ..audit import audit
from ..auth import AuthUser
from ..crypto import Cipher
from ..deps import get_cipher, get_pool, require
from ..errors import BadRequest
from . import client
from .store import DirectoryConfig, load_config, load_role_map, parse_role, resolve_roles

router = APIRouter(prefix="/admin/directory", tags=["directory"])
_view = require(Capability.VIEW_DIRECTORY_CONFIG)
_manage = require(Capability.MANAGE_DIRECTORY)

_TEST_VALID_FOR = timedelta(minutes=30)


async def _log(
    pool: asyncpg.Pool, user: AuthUser, action: str, detail: str, outcome: str = "ok"
) -> None:
    await audit(pool, user.id, action, "directory", outcome=outcome, detail={"detail": detail})


def _sid(value: str) -> str:
    sid = value.strip()
    if not sid:
        raise BadRequest("group_sid is required")
    return sid


def _config_view(cfg: DirectoryConfig) -> DirectoryConfigView:
    fields = {k: v for k, v in vars(cfg).items() if k in DirectoryConfigView.model_fields}
    return DirectoryConfigView(
        **fields,
        has_bind_password=cfg.bind_password_enc is not None,
        has_ca_bundle=cfg.ca_bundle_pem is not None,
    )


async def _current(pool: asyncpg.Pool) -> DirectoryConfigView:
    async with pool.acquire() as conn:
        return _config_view(await load_config(conn))


@router.get("/config")
async def get_directory_config(
    _user: AuthUser = Depends(_view), pool: asyncpg.Pool = Depends(get_pool)
) -> DirectoryConfigView:
    return await _current(pool)


@router.put("/config")
async def put_directory_config(
    body: DirectoryConfigUpdate,
    user: AuthUser = Depends(_manage),
    pool: asyncpg.Pool = Depends(get_pool),
    cipher: Cipher = Depends(get_cipher),
) -> DirectoryConfigView:
    if body.transport not in ("ldaps", "starttls", "plaintext"):
        raise BadRequest("transport must be ldaps|starttls|plaintext")
    if body.discovery not in ("srv", "static"):
        raise BadRequest("discovery must be srv|static")
    if body.on_directory_down not in ("fail_closed", "cache_only"):
        raise BadRequest("on_directory_down must be fail_closed|cache_only")
    new_pw = (body.bind_password or "").strip()
    async with pool.acquire() as conn, conn.transaction():
        stored = await conn.fetchval(
            "SELECT bind_password_enc FROM directory_config WHERE id = 1 FOR UPDATE"
        )
        if body.clear_bind_password:
            pw_enc = None
        else:
            pw_enc = cipher.encrypt(new_pw.encode()) if new_pw else stored
        await conn.execute(
            "UPDATE directory_config SET transport=$1, discovery=$2, domain=$3, servers=$4, "
            "use_global_catalog=$5, base_dn=$6, bind_dn=$7, bind_password_enc=$8, "
            "user_filter=$9, login_attributes=$10, ca_bundle_pem=$11, verify_hostname=$12, "
            "allow_insecure_tls=$13, plaintext_ack=$14, group_source=$15, cache_ttl_secs=$16, "
            "on_directory_down=$17, default_role=$18::role, jwt_ttl_hours=$19, updated_by=$20, "
            "updated_at=now() WHERE id=1",
            body.transport,
            body.discovery,
            body.domain,
            body.servers,
            body.use_global_catalog,
            body.base_dn,
            body.bind_dn,
            pw_enc,
            body.user_filter,
            body.login_attributes,
            body.ca_bundle_pem,
            body.verify_hostname,
            body.allow_insecure_tls,
            body.plaintext_ack,
            body.group_source,
            body.cache_ttl_secs,
            body.on_directory_down,
            body.default_role.value if body.default_role is not None else None,
            body.jwt_ttl_hours,
            user.id,
        )
    await _log(pool, user, "directory.config.update", "config saved")
    return await _current(pool)


@router.post("/test")
async def test_directory(
    body: DirectoryTestRequest,
    user: AuthUser = Depends(_view),
    pool: asyncpg.Pool = Depends(get_pool),
    cipher: Cipher = Depends(get_cipher),
) -> DirectoryTestResult:
    async with pool.acquire() as conn:
        cfg = await load_config(conn)
    steps = await client.test_connection(cfg, cipher, body.sample_user)
    ok = bool(steps) and all(s.ok for s in steps)
    if any(s.name == "service-bind" and s.ok for s in steps):
        async with pool.acquire() as conn:
            await conn.execute("UPDATE directory_config SET last_test_ok_at = now() WHERE id = 1")
    await _log(pool, user, "directory.test", "connection test", "ok" if ok else "fail")
    return DirectoryTestResult(ok=ok, steps=steps)


@router.post("/test-login")
async def test_login_directory(
    body: DirectoryTestLoginRequest,
    _user: AuthUser = Depends(_manage),
    pool: asyncpg.Pool = Depends(get_pool),
    cipher: Cipher = Depends(get_cipher),
) -> DirectoryTestLoginResult:
    async with pool.acquire() as conn:
        cfg = await load_config(conn)
        role_map = await load_role_map(conn)
    try:
        found = await client.authenticate(cfg, cipher, body.username, body.password)
    except client.DirectoryError as exc:
        return DirectoryTestLoginResult(ok=False, detail=str(exc), group_sids=[], roles=[])
    return DirectoryTestLoginResult(
        ok=True,
        detail=f"authenticated via {found.server}",
        dn=found.dn,
        sid=found.sid,
        group_sids=found.group_sids,
        roles=resolve_roles(found.group_sids, role_map, cfg.default_role),
    )


@router.post("/enable")
async def enable_directory(
    force: bool = False,
    user: AuthUser = Depends(_manage),
    pool: asyncpg.Pool = Depends(get_pool),
) -> DirectoryConfigView:
    async with pool.acquire() as conn:
        cfg = await load_config(conn)
        if not (cfg.base_dn and cfg.bind_dn and cfg.bind_password_enc and cfg.servers):
            raise BadRequest(
                "cannot enable: base DN, service bind DN + password, and at least one server "
                "are required"
            )
        if cfg.transport == "plaintext" and not cfg.plaintext_ack:
            raise BadRequest("plaintext transport must be acknowledged before enabling")
        tested = cfg.last_test_ok_at
        fresh = tested is not None and datetime.now(timezone.utc) - tested < _TEST_VALID_FOR
        if not fresh and not force:
            raise BadRequest("run a successful connection test first (or pass ?force=true)")
        await conn.execute(
            "UPDATE directory_config SET enabled = true, updated_by = $1, updated_at = now() "
            "WHERE id = 1",
            user.id,
        )
    await _log(pool, user, "directory.enable", "directory auth enabled")
    return await _current(pool)


@router.post("/disable")
async def disable_directory(
    user: AuthUser = Depends(_manage), pool: asyncpg.Pool = Depends(get_pool)
) -> DirectoryConfigView:
    async with pool.acquire() as conn:
        await conn.execute(
            "UPDATE directory_config SET enabled = false, updated_by = $1, updated_at = now() "
            "WHERE id = 1",
            user.id,
        )
    await _log(pool, user, "directory.disable", "directory auth disabled")
    return await _current(pool)


# ---- group -> role map ----


@router.get("/role-map")
async def list_role_map(
    _user: AuthUser = Depends(_view), pool: asyncpg.Pool = Depends(get_pool)
) -> list[DirectoryRoleMapEntry]:
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            "SELECT group_sid, role::text AS role, group_cn FROM directory_role_map "
            "ORDER BY group_sid, directory_role_map.role"
        )
    return [
        DirectoryRoleMapEntry(group_sid=r["group_sid"], role=role, group_cn=r["group_cn"])
        for r in rows
        if (role := parse_role(r["role"])) is not None
    ]


@router.post("/role-map")
async def add_role_map(
    entry: DirectoryRoleMapEntry,
    user: AuthUser = Depends(_manage),
    pool: asyncpg.Pool = Depends(get_pool),
) -> DirectoryRoleMapEntry:
    sid = _sid(entry.group_sid)
    async with pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO directory_role_map (group_sid, role, group_cn, created_by) "
            "VALUES ($1, $2::role, $3, $4) "
            "ON CONFLICT (group_sid, role) DO UPDATE SET group_cn = EXCLUDED.group_cn",
            sid,
            entry.role.value,
            entry.group_cn,
            user.id,
        )
    await _log(pool, user, "directory.role_map.add", sid)
    return entry


@router.delete("/role-map")
async def delete_role_map(
    entry: DirectoryRoleMapEntry,
    user: AuthUser = Depends(_manage),
    pool: asyncpg.Pool = Depends(get_pool),
) -> dict[str, bool]:
    sid = entry.group_sid.strip()
    async with pool.acquire() as conn:
        await conn.execute(
            "DELETE FROM directory_role_map WHERE group_sid = $1 AND role = $2::role",
            sid,
            entry.role.value,
        )
    await _log(pool, user, "directory.role_map.remove", sid)
    return {"removed": True}


# ---- group -> agent pool grants ----


@router.get("/grants")
async def list_grants(
    _user: AuthUser = Depends(_view), pool: asyncpg.Pool = Depends(get_pool)
) -> list[DirectoryGrantEntry]:
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            "SELECT g.group_sid, g.pool_id, p.name AS pool_name FROM directory_agent_grants g "
            "JOIN agent_pools p ON p.id = g.pool_id ORDER BY g.group_sid, p.name"
        )
    return [DirectoryGrantEntry(**dict(r)) for r in rows]


@router.post("/grants")
async def add_grant(
    entry: DirectoryGrantEntry,
    user: AuthUser = Depends(_manage),
    pool: asyncpg.Pool = Depends(get_pool),
) -> dict[str, bool]:
    sid = _sid(entry.group_sid)
    async with pool.acquire() as conn:
        try:
            await conn.execute(
                "INSERT INTO directory_agent_grants (group_sid, pool_id, created_by) "
                "VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                sid,
                entry.pool_id,
                user.id,
            )
        except asyncpg.ForeignKeyViolationError as exc:
            raise BadRequest("unknown pool") from exc
    await _log(pool, user, "directory.grant.add", sid)
    return {"granted": True}


@router.delete("/grants")
async def remove_grant(
    entry: DirectoryGrantEntry,
    user: AuthUser = Depends(_manage),
    pool: asyncpg.Pool = Depends(get_pool),
) -> dict[str, bool]:
    sid = entry.group_sid.strip()
    async with pool.acquire() as conn:
        await conn.execute(
            "DELETE FROM directory_agent_grants WHERE group_sid = $1 AND pool_id = $2",
            sid,
            entry.pool_id,
        )
    await _log(pool, user, "directory.grant.remove", sid)
    return {"revoked": True}


# ---- group quotas ----


@router.get("/quotas")
async def list_quotas(
    _user: AuthUser = Depends(_view), pool: asyncpg.Pool = Depends(get_pool)
) -> list[GroupQuotaEntry]:
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            "SELECT group_sid, weight, floor_slots, ceil_slots, max_submit_jobs, group_cn "
            "FROM group_quota ORDER BY group_sid"
        )
    return [GroupQuotaEntry(**dict(r)) for r in rows]


@router.put("/quotas")
async def put_quota(
    q: GroupQuotaEntry,
    user: AuthUser = Depends(_manage),
    pool: asyncpg.Pool = Depends(get_pool),
) -> dict[str, bool]:
    sid = _sid(q.group_sid)
    if q.weight <= 0:
        raise BadRequest("weight must be > 0")
    if q.floor_slots < 0 or (q.ceil_slots or 0) < 0 or (q.max_submit_jobs or 0) < 0:
        raise BadRequest("slot limits must be >= 0")
    async with pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO group_quota (group_sid, weight, floor_slots, ceil_slots, "
            "max_submit_jobs, group_cn, updated_by, updated_at) "
            "VALUES ($1, $2, $3, $4, $5, $6, $7, now()) "
            "ON CONFLICT (group_sid) DO UPDATE SET weight = EXCLUDED.weight, "
            "floor_slots = EXCLUDED.floor_slots, ceil_slots = EXCLUDED.ceil_slots, "
            "max_submit_jobs = EXCLUDED.max_submit_jobs, group_cn = EXCLUDED.group_cn, "
            "updated_by = EXCLUDED.updated_by, updated_at = now()",
            sid,
            q.weight,
            q.floor_slots,
            q.ceil_slots,
            q.max_submit_jobs,
            q.group_cn,
            user.id,
        )
    await _log(pool, user, "directory.quota.update", sid)
    return {"saved": True}


@router.delete("/quotas")
async def delete_quota(
    q: GroupQuotaEntry,
    user: AuthUser = Depends(_manage),
    pool: asyncpg.Pool = Depends(get_pool),
) -> dict[str, bool]:
    sid = q.group_sid.strip()
    async with pool.acquire() as conn:
        await conn.execute("DELETE FROM group_quota WHERE group_sid = $1", sid)
    await _log(pool, user, "directory.quota.remove", sid)
    return {"removed": True}
