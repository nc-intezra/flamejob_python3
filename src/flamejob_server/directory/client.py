"""The LDAP client: service bind, user search, user bind, tokenGroups. Port of
``directory/client.rs`` on ldap3.

ldap3 is synchronous, so each operation runs in a small dedicated thread pool: a
directory that hangs can tie up those threads, but never the server.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import ssl
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, TypeVar

import ldap3
from ldap3.core.exceptions import LDAPException

from flamejob_api.schemas import DirectoryTestStep

from ..crypto import Cipher
from .store import DirectoryConfig
from .util import (
    ad_sub_code,
    describe_bind_error,
    escape_filter,
    format_sid,
    password_is_bindable,
)

_T = TypeVar("_T")
_CONNECT_TIMEOUT = 10
_RECEIVE_TIMEOUT = 20  # seconds; ldap3 needs an int
_EXECUTOR = ThreadPoolExecutor(max_workers=8, thread_name_prefix="fj-ldap")
_PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL)


class DirectoryError(Exception):
    """``str()`` is the operator-facing description."""


class ConfigError(DirectoryError):
    def __str__(self) -> str:
        return f"config error: {super().__str__()}"


class Unreachable(DirectoryError):
    def __str__(self) -> str:
        return f"directory unreachable: {super().__str__()}"


class NoSuchUser(DirectoryError):
    def __str__(self) -> str:
        return "no such user"


class BadCredentials(DirectoryError):
    pass


@dataclass
class ResolvedUser:
    dn: str
    sid: str | None
    group_sids: list[str]
    server: str = ""


def tls_context(cfg: DirectoryConfig) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if cfg.allow_insecure_tls:  # an explicit admin choice, shown as such in the UI
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    ctx.check_hostname = cfg.verify_hostname
    ctx.load_default_certs()
    # As in the Rust client, any certificate in the bundle is a trust anchor, root or
    # not. A block that doesn't parse is skipped.
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    for pem in _PEM_CERT.findall(cfg.ca_bundle_pem or ""):
        with contextlib.suppress(ssl.SSLError):
            ctx.load_verify_locations(cadata=pem)
    return ctx


class _Tls(ldap3.Tls):  # type: ignore[misc]
    """ldap3's own TLS setup can't add a private CA to the system roots, and it checks
    host names with a home-grown matcher. Use a normal SSLContext instead."""

    def __init__(self, context: ssl.SSLContext) -> None:
        super().__init__()
        self._context = context
        self.error: str | None = None

    def wrap_socket(self, connection: Any, do_handshake: bool = False) -> None:
        try:
            connection.socket = self._context.wrap_socket(
                connection.socket,
                do_handshake_on_connect=do_handshake,
                server_hostname=connection.server.host,
            )
        except ssl.SSLCertVerificationError as exc:
            # Kept here because ldap3 buries it in nested tuples.
            self.error = f"certificate not trusted: {exc.verify_message}"
            raise


def server_address(cfg: DirectoryConfig, server: str) -> tuple[str, int]:
    """Host and port for a configured server (``host``, ``host:port``, ``[v6]:port``)."""
    ldaps = cfg.transport == "ldaps"
    if cfg.use_global_catalog:
        port = 3269 if ldaps else 3268
    else:
        port = 636 if ldaps else 389
    m = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?|([^:]+)(?::(\d+))?", server.strip())
    if m is None:
        return server.strip(), port  # a bare IPv6 address
    explicit = m.group(2) or m.group(4)
    return m.group(1) or m.group(3), int(explicit) if explicit else port


def _url(cfg: DirectoryConfig, server: str) -> str:
    host, port = server_address(cfg, server)
    scheme = "ldaps" if cfg.transport == "ldaps" else "ldap"
    return f"{scheme}://{f'[{host}]' if ':' in host else host}:{port}"


def _connect(cfg: DirectoryConfig, server: str, user: str, password: str) -> ldap3.Connection:
    """An open, TLS-protected (unless plaintext) but not yet bound connection."""
    host, port = server_address(cfg, server)
    tls = _Tls(tls_context(cfg)) if cfg.transport != "plaintext" else None
    conn = ldap3.Connection(
        ldap3.Server(
            host,
            port=port,
            use_ssl=cfg.transport == "ldaps",
            tls=tls,
            get_info=ldap3.NONE,
            connect_timeout=_CONNECT_TIMEOUT,
        ),
        user=user,
        password=password,
        authentication=ldap3.SIMPLE,
        receive_timeout=_RECEIVE_TIMEOUT,
        check_names=False,  # no schema was fetched
        auto_referrals=False,  # never hand the bind password to another host
    )
    try:
        conn.open()
        if cfg.transport == "starttls" and not conn.start_tls():
            raise Unreachable(f"{_url(cfg, server)}: StartTLS refused: {conn.last_error}")
    except (LDAPException, OSError) as exc:
        reason = tls.error if tls is not None and tls.error else str(exc)
        raise Unreachable(f"{_url(cfg, server)}: {reason}") from exc
    return conn


def _close(conn: ldap3.Connection) -> None:
    with contextlib.suppress(Exception):
        conn.unbind()


def _search(
    conn: ldap3.Connection, base: str, flt: str, scope: str, attribute: str
) -> list[dict[str, Any]]:
    conn.search(base, flt, search_scope=scope, attributes=[attribute])
    if conn.result["result"] != 0:
        raise LDAPException(f"{conn.result['description']}: {conn.result['message']}")
    return [e for e in conn.response or [] if e.get("type") == "searchResEntry"]


def _user_filter(cfg: DirectoryConfig, login: str) -> str:
    return cfg.user_filter.replace("%u", escape_filter(login))


def _bind_password(cfg: DirectoryConfig, cipher: Cipher) -> str | None:
    raw = cipher.decrypt(bytes(cfg.bind_password_enc)) if cfg.bind_password_enc else None
    return raw.decode("utf-8", "replace") if raw is not None else None


def _authenticate_on(
    cfg: DirectoryConfig, server: str, bind_pw: str, login: str, password: str
) -> ResolvedUser:
    url = _url(cfg, server)
    service = _connect(cfg, server, cfg.bind_dn or "", bind_pw)
    try:
        if not service.bind():
            raise Unreachable(f"{url}: service bind failed: {service.result['message']}")
        entries = _search(
            service, cfg.base_dn or "", _user_filter(cfg, login), ldap3.SUBTREE, "objectSid"
        )
        if not entries or not entries[0]["dn"]:
            raise NoSuchUser
        dn: str = entries[0]["dn"]
        raw_sid = entries[0]["raw_attributes"].get("objectSid") or [b""]

        user = _connect(cfg, server, dn, password)
        try:
            if not user.bind():
                raise BadCredentials(
                    describe_bind_error(
                        user.result["result"], ad_sub_code(user.result["message"] or "")
                    )
                )
        finally:
            _close(user)

        groups: list[str] = []
        with contextlib.suppress(LDAPException):  # not AD, or not readable: no groups
            for e in _search(service, dn, "(objectClass=*)", ldap3.BASE, "tokenGroups")[:1]:
                raws = e["raw_attributes"].get("tokenGroups", [])
                groups = [s for raw in raws if (s := format_sid(raw)) is not None]
        return ResolvedUser(dn=dn, sid=format_sid(raw_sid[0]), group_sids=groups, server=server)
    except (LDAPException, OSError) as exc:
        raise Unreachable(f"{url}: {exc}") from exc
    finally:
        _close(service)


def _authenticate(
    cfg: DirectoryConfig, cipher: Cipher, login: str, password: str
) -> ResolvedUser:
    if not password_is_bindable(password):
        raise BadCredentials("empty password")
    if not cfg.base_dn:
        raise ConfigError("base DN not set")
    if not cfg.bind_dn:
        raise ConfigError("service bind DN not set")
    bind_pw = _bind_password(cfg, cipher)
    if not bind_pw:
        raise ConfigError("service bind password not set")
    if not cfg.servers:
        raise ConfigError("no directory servers configured")
    last: Unreachable | None = None
    for server in cfg.servers:
        try:
            return _authenticate_on(cfg, server, bind_pw, login, password)
        except Unreachable as exc:
            last = exc  # try the next server
    assert last is not None  # noqa: S101  servers is non-empty
    raise last


def _test(
    cfg: DirectoryConfig, cipher: Cipher, sample_user: str | None
) -> list[DirectoryTestStep]:
    steps: list[DirectoryTestStep] = []

    def step(name: str, ok: bool, detail: str) -> None:
        steps.append(DirectoryTestStep(name=name, ok=ok, detail=detail))

    if not cfg.servers:
        step("discovery", False, "no servers configured (static list empty)")
        return steps
    step("discovery", True, f"{len(cfg.servers)} server(s): {', '.join(cfg.servers)}")
    url = _url(cfg, cfg.servers[0])
    bind_dn = cfg.bind_dn or ""
    bind_pw = _bind_password(cfg, cipher) or ""
    try:
        conn = _connect(cfg, cfg.servers[0], bind_dn, bind_pw)
    except Unreachable as exc:
        step("connect+tls", False, str(exc.args[0]))
        return steps
    try:
        tls_note = (
            "no TLS — credentials cross the network in cleartext"
            if cfg.transport == "plaintext"
            else f"{cfg.transport} (verify_hostname={str(cfg.verify_hostname).lower()})"
        )
        step("connect+tls", True, f"connected to {url}; {tls_note}")
        if not bind_dn or not bind_pw:
            # An empty name or password would bind anonymously and look like success.
            step("service-bind", False, "service bind DN and password must both be set")
            return steps
        if not conn.bind():
            sub = ad_sub_code(conn.result["message"] or "")
            step(
                "service-bind",
                False,
                describe_bind_error(49, sub)
                if sub is not None
                else f"service bind failed: {conn.result['description']}",
            )
            return steps
        step("service-bind", True, f"bound as {bind_dn}")
        if sample_user:
            n = len(
                _search(
                    conn,
                    cfg.base_dn or "",
                    _user_filter(cfg, sample_user),
                    ldap3.SUBTREE,
                    "objectSid",
                )
            )
            step("sample-search", n == 1, f"filter matched {n} entr{'y' if n == 1 else 'ies'}")
    except (LDAPException, OSError) as exc:
        step("sample-search" if len(steps) > 2 else "service-bind", False, str(exc))
    finally:
        _close(conn)
    return steps


async def _in_thread(fn: Callable[[], _T]) -> _T:
    return await asyncio.get_running_loop().run_in_executor(_EXECUTOR, fn)


async def authenticate(
    cfg: DirectoryConfig, cipher: Cipher, login: str, password: str
) -> ResolvedUser:
    """Verify a login against the directory. Raises DirectoryError."""
    return await _in_thread(lambda: _authenticate(cfg, cipher, login, password))


async def test_connection(
    cfg: DirectoryConfig, cipher: Cipher, sample_user: str | None
) -> list[DirectoryTestStep]:
    return await _in_thread(lambda: _test(cfg, cipher, sample_user))
