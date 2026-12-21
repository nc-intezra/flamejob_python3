"""First-run enrollment: claim token in, CA-signed certificate out."""

from __future__ import annotations

import logging
import os
from pathlib import Path

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from flamejob_api.agent import EnrollRequest, EnrollResponse

_log = logging.getLogger("flamejob.agent")


class EnrollError(RuntimeError):
    pass


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


async def enroll(
    http: httpx.AsyncClient, server: str, name: str, claim_token: str | None, pki_dir: Path
) -> None:
    """Writes ``agent.key.pem``, ``ca.pem`` and, last, ``agent.pem``."""
    if not claim_token:
        raise EnrollError("first run needs --claim-token (or FJ_AGENT_CLAIM_TOKEN)")
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    csr = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(key, hashes.SHA256())
    body = EnrollRequest(
        claim_token=claim_token,
        name=name,
        csr_pem=csr.public_bytes(serialization.Encoding.PEM).decode(),
    )
    try:
        r = await http.post(f"{server}/agent/enroll", json=body.model_dump())
    except httpx.HTTPError as exc:
        raise EnrollError(f"enroll request to {server} failed: {exc}") from exc
    if not r.is_success:
        raise EnrollError(f"enroll rejected (HTTP {r.status_code}): {r.text[:300]}")
    resp = EnrollResponse.model_validate_json(r.content)
    _write_private(
        pki_dir / "agent.key.pem",
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    (pki_dir / "ca.pem").write_text(resp.ca_pem)
    (pki_dir / "agent.pem").write_text(resp.cert_pem)
    _log.info("enrolled as agent %s; certificate saved", resp.agent_id)
