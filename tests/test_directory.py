from __future__ import annotations

from uuid import uuid4

import pytest

from flamejob_core import Role
from flamejob_server.directory import util
from flamejob_server.directory.client import server_address
from flamejob_server.directory.store import (
    REFUSE_DISABLED,
    REFUSE_LOCAL_NAME,
    REFUSE_OTHER_SID,
    REFUSE_SID_ON_LOCAL,
    DirectoryConfig,
    ExistingUser,
    ShadowRefused,
    resolve_roles,
    shadow_user,
)

SID = "S-1-5-21-1-2-3-1000"


def _user(source: str = "directory", sid: str | None = SID, disabled: bool = False) -> ExistingUser:
    return ExistingUser(uuid4(), source, sid, disabled)


def test_sid_formatting() -> None:
    raw = bytes([1, 2, 0, 0, 0, 0, 0, 5]) + (32).to_bytes(4, "little") + (544).to_bytes(4, "little")
    assert util.format_sid(raw) == "S-1-5-32-544"
    assert util.format_sid(raw[:-1]) is None
    assert util.format_sid(b"") is None


def test_filter_escaping_blocks_injection() -> None:
    assert util.escape_filter("a*)(uid=*") == "a\\2a\\29\\28uid=\\2a"
    assert util.escape_filter("josé\\") == "josé\\5c"


def test_bind_errors() -> None:
    diag = "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 775, v2580"
    assert util.describe_bind_error(49, util.ad_sub_code(diag)) == "account locked out"
    assert util.describe_bind_error(49, None) == "invalid credentials"
    assert not util.password_is_bindable("  ")


def test_roles_are_a_union_with_default_only_as_fallback() -> None:
    role_map = [("g1", Role.OPERATOR), ("g2", Role.ADMIN), ("g3", Role.SUPERADMIN)]
    assert resolve_roles(["g1", "g2"], role_map, Role.VIEWER) == [Role.ADMIN, Role.OPERATOR]
    assert resolve_roles(["zz"], role_map, Role.VIEWER) == [Role.VIEWER]
    assert resolve_roles(["zz"], role_map, None) == []


def test_directory_login_never_takes_over_another_account() -> None:
    mine, local, other = _user(), _user("local", None), _user(sid="S-1-5-21-9")
    assert shadow_user(SID, mine, None) == mine.id
    assert shadow_user(SID, mine, local) == mine.id  # known by SID, whatever was typed
    assert shadow_user(SID, None, None) is None  # create
    unbound = _user(sid=None)
    assert shadow_user(SID, None, unbound) == unbound.id
    for by_sid, by_name, why in (
        (None, local, REFUSE_LOCAL_NAME),
        (None, other, REFUSE_OTHER_SID),
        (_user("local"), None, REFUSE_SID_ON_LOCAL),
        (_user(disabled=True), None, REFUSE_DISABLED),
        (None, _user(sid=None, disabled=True), REFUSE_DISABLED),
    ):
        with pytest.raises(ShadowRefused, match=why):
            shadow_user(SID, by_sid, by_name)
    with pytest.raises(ShadowRefused):
        shadow_user(None, None, mine)  # no SID can't claim a row bound to one


@pytest.mark.parametrize(
    ("server", "transport", "gc", "want"),
    [
        ("dc1", "ldaps", False, ("dc1", 636)),
        ("dc1", "starttls", False, ("dc1", 389)),
        ("dc1", "ldaps", True, ("dc1", 3269)),
        ("dc1:1636", "ldaps", True, ("dc1", 1636)),
        ("[fd00::1]:636", "ldaps", False, ("fd00::1", 636)),
        ("fd00::1", "plaintext", True, ("fd00::1", 3268)),
    ],
)
def test_server_address(server: str, transport: str, gc: bool, want: tuple[str, int]) -> None:
    cfg = DirectoryConfig.__new__(DirectoryConfig)
    cfg.transport, cfg.use_global_catalog = transport, gc
    assert server_address(cfg, server) == want
