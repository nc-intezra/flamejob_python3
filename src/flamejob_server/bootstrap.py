"""First-start seeding and startup safety checks. Port of ``bootstrap.rs``."""

from __future__ import annotations

import logging
import os
import secrets
import string
from pathlib import Path

import asyncpg

from .auth import hash_password
from .config import AuthCfg, Config

_log = logging.getLogger("flamejob.bootstrap")

# The built-in default, and the placeholders of the example configurations.
_PUBLIC_SECRETS = (AuthCfg().jwt_secret, "", "CHANGE-ME", "change-me-in-production")


class StartupRefused(SystemExit):
    """The configuration is unsafe to run; the message says how to fix it."""


def check_secrets(cfg: Config) -> None:
    """FJ-001: refuse the public default signing secret, with which anyone can mint a
    superadmin session. Also refuse a data-key file that is configured but unusable:
    falling back to a key derived from the JWT secret would hide the mistake."""
    if cfg.auth.jwt_secret in _PUBLIC_SECRETS and not cfg.allow_dev_secret:
        raise StartupRefused(
            "flamejobd: [auth].jwt_secret is still a published default. "
            "Set FJ_AUTH__JWT_SECRET (or [auth].jwt_secret) to a random value, e.g. "
            "`openssl rand -hex 32`. If this database already holds cracked passwords and has "
            "no [crypto].plaintext_key_file, they are encrypted with a key derived from the "
            "current secret: export them first. For throwaway development only, set "
            "FJ_ALLOW_DEV_SECRET=true."
        )
    path = cfg.crypto.plaintext_key_file
    if path:
        try:
            ok = len(bytes.fromhex(Path(path).read_text(encoding="utf-8").strip())) == 32
            reason = "it must hold exactly 64 hex digits"
        except (OSError, ValueError) as exc:
            ok, reason = False, str(exc)
        if not ok:
            raise StartupRefused(
                f"flamejobd: [crypto].plaintext_key_file {path} is unusable: {reason}. "
                "(The Rust server ignores this and silently derives a key from the JWT secret; "
                "if yours has been running that way, unset the option to keep reading that data.)"
            )


async def ensure_superadmin(pool: asyncpg.Pool) -> None:
    """Seed the break-glass superadmin on an empty database."""
    async with pool.acquire() as conn, conn.transaction():
        # Two processes starting together must not both seed.
        await conn.execute("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE")
        if await conn.fetchval("SELECT count(*) FROM users") > 0:
            return
        password = os.environ.get("FJ_BOOTSTRAP_PASSWORD")
        generated = not password
        if not password:
            alphabet = string.ascii_letters + string.digits
            password = "".join(secrets.choice(alphabet) for _ in range(16))
        user_id = await conn.fetchval(
            "INSERT INTO users (username, source, password_hash) "
            "VALUES ('superadmin', 'local', $1) RETURNING id",
            hash_password(password),
        )
        await conn.execute(
            "INSERT INTO user_roles (user_id, role) VALUES ($1, 'superadmin')", user_id
        )
    if generated:
        # The only time it is ever shown; the operator has no other way to learn it.
        _log.warning("seeded break-glass superadmin: username=superadmin password=%s", password)
    else:
        _log.warning("seeded break-glass superadmin from FJ_BOOTSTRAP_PASSWORD")
