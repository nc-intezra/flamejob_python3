"""Pure LDAP helpers. Port of ``directory/util.rs``."""

from __future__ import annotations

import re
import struct

_FILTER_ESCAPES = {"*": "\\2a", "(": "\\28", ")": "\\29", "\\": "\\5c", "\0": "\\00"}

_AD_SUB_CODES = {
    "52e": "invalid credentials",
    "525": "no such user",
    "530": "not permitted to sign in at this time",
    "531": "not permitted to sign in from this workstation",
    "532": "password expired",
    "533": "account disabled",
    "701": "account expired",
    "773": "password must be reset",
    "775": "account locked out",
}


def format_sid(raw: bytes) -> str | None:
    """A binary objectSid as ``S-1-5-…``; None if malformed."""
    if len(raw) < 8 or len(raw) != 8 + raw[1] * 4:
        return None
    subs = struct.unpack(f"<{raw[1]}I", raw[8:])
    return "-".join(["S", str(raw[0]), str(int.from_bytes(raw[2:8], "big")), *map(str, subs)])


def escape_filter(value: str) -> str:
    """RFC 4515 escaping: a login name can never change the search filter."""
    return "".join(_FILTER_ESCAPES.get(c, c) for c in value)


def password_is_bindable(password: str) -> bool:
    """LDAP treats a bind with an empty password as anonymous, and *succeeds*."""
    return bool(password.strip())


def ad_sub_code(diagnostic: str) -> str | None:
    """The ``data 52e`` code in an AD bind failure."""
    parts = diagnostic.lower().split("data ")
    m = re.match(r"[0-9a-f]+", parts[1]) if len(parts) > 1 else None
    return m.group() if m else None


def describe_bind_error(result_code: int, sub_code: str | None) -> str:
    if result_code == 49:
        return _AD_SUB_CODES.get((sub_code or "").lower(), "invalid credentials")
    return f"bind failed (LDAP result {result_code})"
