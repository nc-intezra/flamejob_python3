"""Stored directory configuration, role resolution and the shadow-account rule."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

import asyncpg

from flamejob_core import Role


@dataclass
class DirectoryConfig:
    """The ``directory_config`` row."""

    enabled: bool
    transport: str  # ldaps | starttls | plaintext
    discovery: str
    domain: str | None
    servers: list[str]
    use_global_catalog: bool
    base_dn: str | None
    bind_dn: str | None
    bind_password_enc: bytes | None
    user_filter: str
    login_attributes: list[str]
    ca_bundle_pem: str | None
    verify_hostname: bool
    allow_insecure_tls: bool
    plaintext_ack: bool
    group_source: str
    cache_ttl_secs: int
    on_directory_down: str
    default_role: Role | None
    jwt_ttl_hours: int
    last_test_ok_at: datetime | None
    updated_at: datetime | None


def parse_role(s: str | None) -> Role | None:
    try:
        return Role(s) if s is not None else None
    except ValueError:
        return None


async def load_config(conn: asyncpg.Connection) -> DirectoryConfig:
    row = await conn.fetchrow(
        "SELECT enabled, transport, discovery, domain, servers, use_global_catalog, "
        "base_dn, bind_dn, bind_password_enc, user_filter, login_attributes, ca_bundle_pem, "
        "verify_hostname, allow_insecure_tls, plaintext_ack, group_source, cache_ttl_secs, "
        "on_directory_down, default_role::text AS default_role, jwt_ttl_hours, "
        "last_test_ok_at, updated_at FROM directory_config WHERE id = 1"
    )
    values = dict(row)
    values["default_role"] = parse_role(values["default_role"])
    return DirectoryConfig(**values)


async def load_role_map(conn: asyncpg.Connection) -> list[tuple[str, Role]]:
    rows = await conn.fetch("SELECT group_sid, role::text AS role FROM directory_role_map")
    return [(r["group_sid"], role) for r in rows if (role := parse_role(r["role"])) is not None]


def resolve_roles(
    member_sids: list[str], role_map: list[tuple[str, Role]], default_role: Role | None
) -> list[Role]:
    """Every role mapped from the user's groups, highest first; else the default role;
    else none, which denies the login."""
    member = set(member_sids)
    have = {role for sid, role in role_map if sid in member}
    if not have and default_role is not None:
        have = {default_role}
    order = (Role.SUPERADMIN, Role.ADMIN, Role.OPERATOR, Role.VIEWER)
    return [r for r in order if r in have]


# ---- which users row a verified directory login may use ----


@dataclass(frozen=True)
class ExistingUser:
    id: UUID
    source: str
    external_sid: str | None
    disabled: bool


REFUSE_DISABLED = "flamejob account is disabled"
REFUSE_LOCAL_NAME = "login name belongs to a local account"
REFUSE_OTHER_SID = "login name is linked to a different directory account"
REFUSE_SID_ON_LOCAL = "directory SID is attached to a non-directory account"


class ShadowRefused(Exception):
    pass


def shadow_user(
    sid: str | None, by_sid: ExistingUser | None, by_name: ExistingUser | None
) -> UUID | None:
    """The row this login may use, or None to create one. Raises ShadowRefused.

    Matched by the account's objectSid, never by the typed name alone: in Rust v2.7.3
    an AD account named like a local user took that row over, including the break-glass
    superadmin's (fixed there after the release, in PR #82)."""
    if sid is not None and by_sid is not None:
        if by_sid.source != "directory":
            raise ShadowRefused(REFUSE_SID_ON_LOCAL)
        if by_sid.disabled:
            raise ShadowRefused(REFUSE_DISABLED)
        return by_sid.id
    if by_name is None:
        return None
    if by_name.source != "directory":
        raise ShadowRefused(REFUSE_LOCAL_NAME)
    if by_name.external_sid is not None and by_name.external_sid != sid:
        raise ShadowRefused(REFUSE_OTHER_SID)
    if by_name.disabled:
        raise ShadowRefused(REFUSE_DISABLED)
    return by_name.id
