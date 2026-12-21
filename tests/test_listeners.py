from __future__ import annotations

import datetime as dt
import socket
import ssl

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from flamejob_server.bootstrap import StartupRefused, check_secrets
from flamejob_server.config import AuthCfg, Config, CryptoCfg, parse_bind
from flamejob_server.listeners import Listener, _listen, dashboard_app
from flamejob_server.routes_settings import server_context


def self_signed(name: str = "localhost") -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    return (
        cert.public_bytes(pem).decode(),
        key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ).decode(),
    )


async def test_https_listener_serves_and_stops() -> None:
    cert, key = self_signed()
    listener = Listener(dashboard_app("<p>hi"), "127.0.0.1:0", server_context(cert, key))
    port = listener._sock.getsockname()[1]
    trust = ssl.create_default_context(cadata=cert)
    async with httpx.AsyncClient(verify=trust) as c:
        assert (await c.get(f"https://localhost:{port}/")).text == "<p>hi"
    assert listener.running
    await listener.stop()
    assert not listener.running


def test_mismatched_key_is_refused() -> None:
    with pytest.raises(ValueError, match="valid PEM pair"):
        server_context(self_signed()[0], self_signed()[1])


def test_parse_bind() -> None:
    assert parse_bind("0.0.0.0:8443") == ("0.0.0.0", 8443)
    assert parse_bind("[::1]:9") == ("::1", 9)
    for bad in ("8443", "host:", "h:99999"):
        with pytest.raises(ValueError):
            parse_bind(bad)


def test_startup_refuses_public_secret_and_broken_key_file() -> None:
    with pytest.raises(StartupRefused, match="jwt_secret"):
        check_secrets(Config())
    with pytest.raises(StartupRefused, match="jwt_secret"):
        check_secrets(Config(auth=AuthCfg(jwt_secret="CHANGE-ME")))
    check_secrets(Config(allow_dev_secret=True))
    auth = AuthCfg(jwt_secret="x" * 40)
    with pytest.raises(StartupRefused, match="plaintext_key_file"):
        check_secrets(Config(auth=auth, crypto=CryptoCfg(plaintext_key_file="/nonexistent")))


def test_listener_answers_without_delay() -> None:
    """asyncio sets TCP_NODELAY only on sockets that name TCP; without it a reply waits 40 ms."""
    sock = _listen("127.0.0.1:0")
    assert sock.proto == socket.IPPROTO_TCP
    sock.close()
