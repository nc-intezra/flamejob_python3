"""Sitewide settings: the dashboard's HTTPS certificate. Port of ``settings.rs``."""

from __future__ import annotations

import ssl
import tempfile
from pathlib import Path

import asyncpg
from fastapi import APIRouter, Depends, Request

from flamejob_api.schemas import SiteSettingsUpdate, SiteSettingsView
from flamejob_core import Capability

from .audit import audit
from .auth import AuthUser
from .config import Config
from .crypto import Cipher
from .deps import get_cipher, get_config, get_pool, require
from .errors import BadRequest
from .pki import fingerprint_of_pem

router = APIRouter(tags=["meta"])
_manage_settings = require(Capability.MANAGE_SETTINGS)

_SELECT = (
    "SELECT https_enabled, tls_cert_pem, tls_key_enc, updated_at FROM site_settings WHERE id = 1"
)


def server_context(cert_pem: str, key_pem: str) -> ssl.SSLContext:
    """A server TLS context from PEM text. Raises ValueError if they aren't a pair."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    # OpenSSL only loads a key from a file; this one is private and short-lived.
    with tempfile.TemporaryDirectory(prefix="fj-tls-") as tmp:
        cert, key = Path(tmp, "cert.pem"), Path(tmp, "key.pem")
        cert.write_text(cert_pem)
        key.touch(mode=0o600)
        key.write_text(key_pem)
        try:
            # An encrypted key would otherwise prompt on the server's terminal.
            ctx.load_cert_chain(cert, key, password=lambda: b"")
        except (ssl.SSLError, OSError) as exc:
            raise ValueError(f"certificate/key is not a valid PEM pair: {exc}") from exc
    return ctx


def _decrypt_key(cipher: Cipher, enc: bytes | None) -> str | None:
    raw = cipher.decrypt(bytes(enc)) if enc is not None else None
    return raw.decode("utf-8", "replace") if raw is not None else None


async def stored_context(pool: asyncpg.Pool, cipher: Cipher) -> ssl.SSLContext | None:
    """The TLS context for the sitewide HTTPS listener; None when it is switched off."""
    async with pool.acquire() as conn:
        row = await conn.fetchrow(_SELECT)
    if row is None or not row["https_enabled"] or row["tls_cert_pem"] is None:
        return None
    key = _decrypt_key(cipher, row["tls_key_enc"])
    if key is None:
        raise ValueError("the stored TLS key can't be decrypted (was the data key changed?)")
    return server_context(row["tls_cert_pem"], key)


async def _view(request: Request, pool: asyncpg.Pool, cfg: Config) -> SiteSettingsView:
    async with pool.acquire() as conn:
        row = await conn.fetchrow(_SELECT)
    fingerprint = None
    if row["tls_cert_pem"] is not None:
        try:
            fingerprint = fingerprint_of_pem(row["tls_cert_pem"])
        except ValueError:
            pass
    return SiteSettingsView(
        https_enabled=row["https_enabled"],
        has_cert=row["tls_cert_pem"] is not None,
        has_key=row["tls_key_enc"] is not None,
        https_listening=request.app.state.site_https.listening,
        https_bind=cfg.web.https_bind,
        cert_fingerprint=fingerprint,
        updated_at=row["updated_at"],
    )


@router.get("/admin/site-settings")
async def get_site_settings(
    request: Request,
    _user: AuthUser = Depends(_manage_settings),
    pool: asyncpg.Pool = Depends(get_pool),
    cfg: Config = Depends(get_config),
) -> SiteSettingsView:
    return await _view(request, pool, cfg)


@router.put("/admin/site-settings")
async def put_site_settings(
    request: Request,
    body: SiteSettingsUpdate,
    user: AuthUser = Depends(_manage_settings),
    pool: asyncpg.Pool = Depends(get_pool),
    cfg: Config = Depends(get_config),
    cipher: Cipher = Depends(get_cipher),
) -> SiteSettingsView:
    new_cert = (body.tls_cert_pem or "").strip() or None
    new_key = (body.tls_key_pem or "").strip() or None
    async with pool.acquire() as conn, conn.transaction():
        row = await conn.fetchrow(_SELECT + " FOR UPDATE")
        cert = new_cert or row["tls_cert_pem"]
        key = new_key or _decrypt_key(cipher, row["tls_key_enc"])
        if body.https_enabled and (cert is None or key is None):
            raise BadRequest("enabling HTTPS requires both a certificate and a private key")
        if cert is not None and key is not None and (new_cert or new_key or body.https_enabled):
            try:
                server_context(cert, key)
            except ValueError as exc:
                raise BadRequest(str(exc)) from exc
        await conn.execute(
            "UPDATE site_settings SET https_enabled = $1, tls_cert_pem = $2, tls_key_enc = $3, "
            "updated_at = now(), updated_by = $4 WHERE id = 1",
            body.https_enabled,
            cert,
            cipher.encrypt(new_key.encode()) if new_key else row["tls_key_enc"],
            user.id,
        )
    await audit(
        pool, user.id, "settings.update", "site_settings", "1",
        detail={
            "https_enabled": body.https_enabled,
            "new_cert": new_cert is not None,
            "new_key": new_key is not None,
        },
    )
    request.app.state.site_https.reload()
    return await _view(request, pool, cfg)
