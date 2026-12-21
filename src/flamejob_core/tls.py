"""How clients trust the control plane: the agent, ``fj``, the TUI and the client library."""

from __future__ import annotations

import logging
import re
import ssl
from pathlib import Path

_log = logging.getLogger("flamejob.tls")
_PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL)


class TlsConfigError(RuntimeError):
    pass


def client_context(ca_bundle: Path | None = None, insecure: bool = False) -> ssl.SSLContext:
    """System roots plus an optional private CA bundle."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if insecure:
        _log.warning(
            "TLS certificate verification DISABLED (--insecure-tls / FJ_AGENT_INSECURE_TLS): "
            "the control-plane connection is not authenticated — use only in a lab"
        )
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    ctx.load_default_certs()
    if ca_bundle is not None:
        try:
            text = ca_bundle.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise TlsConfigError(f"read --ca-bundle {ca_bundle}: {exc}") from exc
        added = 0
        for pem in _PEM_CERT.findall(text):
            try:
                ctx.load_verify_locations(cadata=pem)
                added += 1
            except ssl.SSLError:
                continue
        if added == 0:
            raise TlsConfigError(f"--ca-bundle {ca_bundle} contained no usable CERTIFICATE blocks")
        # Any certificate in the bundle is a trust anchor, as in the Rust agent.
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return ctx
