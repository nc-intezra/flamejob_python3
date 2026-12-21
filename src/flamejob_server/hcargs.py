"""Allowlist-first validator for custom hashcat arguments (FJ-004).

Port of ``crates/flamejob-server/src/hcargs.rs`` (v2.7.3): the option catalogue, a
shell-free tokenizer, the semi-custom validator and the full-command parser. This
is the authoritative submit-time check; anything not catalogued as *tuning* is
refused. It must never accept what the Rust validator refuses, so the two are
fuzzed against each other (``tools/conformance``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from uuid import UUID


class _C(Enum):
    MANAGED = "managed"  # set by flamejob; overriding breaks status/result capture
    DANGEROUS = "dangerous"  # reads/writes agent files or defeats result capture
    INFORMATIONAL = "informational"  # meaningless inside a job run
    RESOURCE = "resource"  # comes from the structured pickers
    TUNING = "tuning"  # the only category accepted from a user


class _V(Enum):
    FLAG = "flag"
    INT = "int"
    STR = "str"


@dataclass(frozen=True)
class _Opt:
    long: str
    short: str | None
    value: _V
    category: _C


_TABLE: tuple[_Opt, ...] = (
    _Opt("hash-type", "m", _V.STR, _C.MANAGED),
    _Opt("attack-mode", "a", _V.INT, _C.MANAGED),
    _Opt("workload-profile", "w", _V.INT, _C.MANAGED),
    _Opt("session", None, _V.STR, _C.MANAGED),
    _Opt("potfile-path", None, _V.STR, _C.MANAGED),
    _Opt("outfile", "o", _V.STR, _C.MANAGED),
    _Opt("outfile-format", None, _V.STR, _C.MANAGED),
    _Opt("restore-file-path", None, _V.STR, _C.MANAGED),
    _Opt("restore", None, _V.FLAG, _C.MANAGED),
    _Opt("skip", "s", _V.INT, _C.MANAGED),
    _Opt("limit", "l", _V.INT, _C.MANAGED),
    _Opt("status", None, _V.FLAG, _C.MANAGED),
    _Opt("status-json", None, _V.FLAG, _C.MANAGED),
    _Opt("status-timer", None, _V.INT, _C.MANAGED),
    _Opt("quiet", None, _V.FLAG, _C.MANAGED),
    _Opt("debug-file", None, _V.STR, _C.DANGEROUS),
    _Opt("induction-dir", None, _V.STR, _C.DANGEROUS),
    _Opt("markov-hcstat2", None, _V.STR, _C.DANGEROUS),
    _Opt("stdout", None, _V.FLAG, _C.DANGEROUS),
    _Opt("remove", None, _V.FLAG, _C.DANGEROUS),
    _Opt("remove-timer", None, _V.INT, _C.DANGEROUS),
    _Opt("potfile-disable", None, _V.FLAG, _C.DANGEROUS),
    _Opt("help", "h", _V.FLAG, _C.INFORMATIONAL),
    _Opt("version", "V", _V.FLAG, _C.INFORMATIONAL),
    _Opt("benchmark", "b", _V.FLAG, _C.INFORMATIONAL),
    _Opt("speed-only", None, _V.FLAG, _C.INFORMATIONAL),
    _Opt("progress-only", None, _V.FLAG, _C.INFORMATIONAL),
    _Opt("show", None, _V.FLAG, _C.INFORMATIONAL),
    _Opt("left", None, _V.FLAG, _C.INFORMATIONAL),
    _Opt("identify", None, _V.FLAG, _C.INFORMATIONAL),
    _Opt("backend-info", None, _V.FLAG, _C.INFORMATIONAL),
    _Opt("keyspace", None, _V.FLAG, _C.INFORMATIONAL),
    _Opt("rules-file", "r", _V.STR, _C.RESOURCE),
    _Opt("optimized-kernel-enable", "O", _V.FLAG, _C.TUNING),
    _Opt("kernel-accel", "n", _V.INT, _C.TUNING),
    _Opt("kernel-loops", "u", _V.INT, _C.TUNING),
    _Opt("kernel-threads", "T", _V.INT, _C.TUNING),
    _Opt("slow-candidates", "S", _V.FLAG, _C.TUNING),
    _Opt("backend-devices", "d", _V.STR, _C.TUNING),
    _Opt("spin-damp", None, _V.INT, _C.TUNING),
    _Opt("hwmon-temp-abort", None, _V.INT, _C.TUNING),
    _Opt("hwmon-disable", None, _V.FLAG, _C.TUNING),
    _Opt("increment", "i", _V.FLAG, _C.TUNING),
    _Opt("increment-min", None, _V.INT, _C.TUNING),
    _Opt("increment-max", None, _V.INT, _C.TUNING),
    _Opt("custom-charset1", "1", _V.STR, _C.TUNING),
    _Opt("custom-charset2", "2", _V.STR, _C.TUNING),
    _Opt("custom-charset3", "3", _V.STR, _C.TUNING),
    _Opt("custom-charset4", "4", _V.STR, _C.TUNING),
    _Opt("rule-left", "j", _V.STR, _C.TUNING),
    _Opt("rule-right", "k", _V.STR, _C.TUNING),
    _Opt("generate-rules", "g", _V.INT, _C.TUNING),
    _Opt("generate-rules-func-min", None, _V.INT, _C.TUNING),
    _Opt("generate-rules-func-max", None, _V.INT, _C.TUNING),
    _Opt("generate-rules-seed", None, _V.INT, _C.TUNING),
    _Opt("markov-threshold", "t", _V.INT, _C.TUNING),
    _Opt("markov-classic", None, _V.FLAG, _C.TUNING),
    _Opt("markov-disable", None, _V.FLAG, _C.TUNING),
    _Opt("runtime", None, _V.INT, _C.TUNING),
    _Opt("segment-size", None, _V.INT, _C.TUNING),
    _Opt("bitmap-min", None, _V.INT, _C.TUNING),
    _Opt("bitmap-max", None, _V.INT, _C.TUNING),
    _Opt("loopback", None, _V.FLAG, _C.TUNING),
)
_BY_LONG = {o.long: o for o in _TABLE}
_BY_SHORT = {o.short: o for o in _TABLE if o.short is not None}

# Rust's char::is_whitespace (Unicode White_Space). str.isspace() also accepts
# U+001C..U+001F, which would split tokens differently.
_WS = frozenset(
    "\t\n\x0b\x0c\r \x85\xa0\u1680\u2028\u2029\u202f\u205f\u3000"
    + "".join(chr(c) for c in range(0x2000, 0x200B))
)
_INT_RE = re.compile(r"[+-]?[0-9]+", re.ASCII)


def _parse_int(value: str, bits: int) -> int | None:
    """Rust ``str::parse::<iN>``: ASCII digits, optional sign, range-checked. Python's
    ``int()`` would also take underscores, spaces and non-ASCII digits."""
    if len(value) > 64 or not _INT_RE.fullmatch(value):
        return None
    n = int(value)
    limit = 1 << (bits - 1)
    return n if -limit <= n < limit else None


_UUID_RE = re.compile(
    r"(?:[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
    r"|urn:uuid:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
    r"|\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\})",
    re.ASCII | re.IGNORECASE,
)


def _parse_uuid(s: str) -> UUID | None:
    if not _UUID_RE.fullmatch(s) or (s[:1] in "uU" and not s.startswith("urn:uuid:")):
        return None
    return UUID(s)


@dataclass(frozen=True)
class Diagnostic:
    index: int
    token: str
    reason: str


@dataclass
class Report:
    ok: bool
    normalized: list[str]
    errors: list[Diagnostic]

    def error_summary(self) -> str:
        if not self.errors:
            return "invalid custom arguments"
        return "custom hashcat arguments rejected \u2014 " + _join(self.errors)


def _join(errors: list[Diagnostic]) -> str:
    return "; ".join(f"`{d.token}`: {d.reason}" for d in errors)


def _cross_check(spec: _Opt, attack_mode: int) -> str | None:
    name = f"--{spec.long}"
    mask_only = spec.long in (
        "increment",
        "increment-min",
        "increment-max",
    ) or spec.long.startswith("custom-charset")
    if mask_only and attack_mode != 3:
        return f"{name} applies only to mask attacks (-a 3); this job uses -a {attack_mode}"
    if spec.long in ("rule-left", "rule-right") and attack_mode != 1:
        return f"{name} applies only to combinator attacks (-a 1); this job uses -a {attack_mode}"
    return None


def _split_option(
    idx: int, tok: str, errors: list[Diagnostic]
) -> tuple[_Opt, str, str | None] | None:
    """Resolve a dash token to ``(spec, display name, inline value)``, or record why
    it is not an option and return None."""
    if tok.startswith("--"):
        rest = tok[2:]
        if not rest:
            errors.append(Diagnostic(idx, tok, "`--` is not a valid option"))
            return None
        name, eq, val = rest.partition("=")
        spec = _BY_LONG.get(name)
        disp, inline = f"--{name}", (val if eq else None)
    else:
        if len(tok) == 1:
            errors.append(Diagnostic(idx, tok, "`-` is not a valid option"))
            return None
        spec = _BY_SHORT.get(tok[1])
        disp, inline = f"-{tok[1]}", (tok[2:] or None)
    if spec is None:
        errors.append(Diagnostic(idx, tok, f"unknown or unsupported option {disp}"))
        return None
    return spec, disp, inline


_REFUSALS = {
    _C.MANAGED: "{} is set by flamejob and can't be overridden here",
    _C.DANGEROUS: "{} is not allowed \u2014 it can read or write files on the agent, "
    "or defeat result capture",
    _C.INFORMATIONAL: "{} has no effect inside a job run",
    _C.RESOURCE: "{}: wordlists, rules and masks come from the structured pickers, "
    "not custom args",
}


def validate(tokens: list[str], attack_mode: int) -> Report:
    """Validate semi-custom tuning arguments. ``normalized`` is empty unless ok."""
    errors: list[Diagnostic] = []
    normalized: list[str] = []
    i = 0
    while i < len(tokens):
        idx, tok = i, tokens[i]
        i += 1
        if not tok:
            errors.append(Diagnostic(idx, tok, "empty argument"))
            continue
        if not tok.startswith("-"):
            errors.append(
                Diagnostic(
                    idx,
                    tok,
                    "stray value \u2014 wordlists, rules and masks come from the structured "
                    "fields, not custom args",
                )
            )
            continue
        split = _split_option(idx, tok, errors)
        if split is None:
            continue
        spec, disp, inline = split
        refusal = _REFUSALS.get(spec.category)
        if refusal is not None:
            errors.append(Diagnostic(idx, tok, refusal.format(disp)))
            continue
        separate: str | None = None
        if spec.value is _V.FLAG:
            if inline is not None:
                errors.append(Diagnostic(idx, tok, f"{disp} takes no value"))
                continue
        else:
            if inline is not None:
                value = inline
            elif i < len(tokens):
                value = separate = tokens[i]
                i += 1
            else:
                errors.append(Diagnostic(idx, tok, f"{disp} expects a value"))
                continue
            if not value:
                errors.append(Diagnostic(idx, tok, f"{disp} expects a non-empty value"))
                continue
            if spec.value is _V.INT and _parse_int(value, 64) is None:
                errors.append(
                    Diagnostic(idx, tok, f"{disp} expects an integer, got `{value}`")
                )
                continue
        reason = _cross_check(spec, attack_mode)
        if reason is not None:
            errors.append(Diagnostic(idx, tok, reason))
            continue
        normalized.append(tok)
        if separate is not None:
            normalized.append(separate)
    return Report(ok=not errors, normalized=[] if errors else normalized, errors=errors)


def runs_whole(extra_args: list[str]) -> bool:
    """Whether these (validated) arguments rule out ``--skip``/``--limit``: hashcat won't
    split an ``--increment`` run, so it has to be a single chunk."""
    return any(a == "-i" or a.partition("=")[0] == "--increment" for a in extra_args)


def tokenize(raw: str) -> list[str]:
    """Split like a shell would, without a shell: quotes and backslashes group and
    escape; nothing is ever expanded or substituted."""
    tokens: list[str] = []
    cur: list[str] = []
    has_token = False
    i, n = 0, len(raw)
    while i < n:
        c = raw[i]
        i += 1
        if c in _WS:
            if has_token:
                tokens.append("".join(cur))
                cur, has_token = [], False
            continue
        has_token = True
        if c == "'":
            end = raw.find("'", i)
            end = n if end == -1 else end
            cur.append(raw[i:end])
            i = end + 1
        elif c == '"':
            while i < n:
                q = raw[i]
                i += 1
                if q == '"':
                    break
                if q == "\\" and i < n and raw[i] in '"\\':
                    q = raw[i]
                    i += 1
                cur.append(q)
        elif c == "\\":
            if i < n:
                cur.append(raw[i])
                i += 1
        else:
            cur.append(c)
    if has_token:
        tokens.append("".join(cur))
    return tokens


def effective_preview(attack_mode: int, extra: list[str]) -> list[str]:
    """A representative argv for the UI: the managed core plus the accepted flags."""
    return [
        "hashcat",
        "-m",
        "<hash-type>",
        "-a",
        str(attack_mode),
        "<hash-file>",
        "<wordlist|mask>",
        "--session=<id>",
        "--status",
        "--status-json",
        "--potfile-path=<managed>",
        "--outfile=<managed>",
        "--quiet",
        *extra,
    ]


@dataclass(frozen=True)
class ResourceRef:
    """A file named in a full command: a plain name, or ``@wordlist:<id>``/``@rule:<id>``."""

    raw: str
    explicit_id: UUID | None = None

    @staticmethod
    def looks_explicit(raw: str) -> bool:
        return raw.startswith(("@wordlist:", "@rule:"))

    @staticmethod
    def parse(raw: str) -> ResourceRef:
        rid = _parse_uuid(raw.split(":", 1)[1]) if ResourceRef.looks_explicit(raw) else None
        return ResourceRef(raw=raw, explicit_id=rid)


@dataclass
class FullParse:
    ok: bool = False
    attack_mode: int | None = None
    hash_type: int | None = None
    wordlist: ResourceRef | None = None
    wordlist2: ResourceRef | None = None
    rules: list[ResourceRef] = field(default_factory=list)
    mask: str | None = None
    extra_args: list[str] = field(default_factory=list)
    errors: list[Diagnostic] = field(default_factory=list)

    def error_summary(self) -> str:
        if not self.errors:
            return "invalid custom command"
        return "custom command rejected \u2014 " + _join(self.errors)


_SUPPORTED_MODES = (0, 1, 3, 6, 7)
_ARITY = {
    0: (1, "a wordlist attack (-a 0) takes exactly one wordlist"),
    1: (2, "a combinator attack (-a 1) takes exactly two wordlists (left then right)"),
    3: (1, "a mask attack (-a 3) takes exactly one mask"),
    6: (2, "a hybrid attack (-a 6) takes a wordlist then a mask"),
    7: (2, "a hybrid attack (-a 7) takes a mask then a wordlist"),
}


def parse_full(tokens: list[str]) -> FullParse:
    """Parse a whole typed hashcat command. ``-m``/``-a``/``-r`` and the positionals are
    extracted; everything else goes through :func:`validate`."""
    p = FullParse()
    errors = p.errors
    attack_mode: int | None = None
    positionals: list[tuple[int, str]] = []
    rest: list[str] = []
    i = 0
    while i < len(tokens):
        idx, tok = i, tokens[i]
        i += 1
        if not tok:
            errors.append(Diagnostic(idx, tok, "empty argument"))
            continue
        if not tok.startswith("-"):
            positionals.append((idx, tok))
            continue
        split = _split_option(idx, tok, errors)
        if split is None:
            continue
        spec, disp, inline = split
        if spec.long not in ("hash-type", "attack-mode", "rules-file"):
            rest.append(tok)
            if spec.value is not _V.FLAG and inline is None and i < len(tokens):
                rest.append(tokens[i])
                i += 1
            continue
        if inline is not None:
            value = inline
        elif i < len(tokens):
            value = tokens[i]
            i += 1
        else:
            errors.append(Diagnostic(idx, tok, f"{disp} expects a value"))
            continue
        if not value:
            errors.append(Diagnostic(idx, tok, f"{disp} expects a non-empty value"))
        elif spec.long == "hash-type":
            ht = _parse_int(value, 32)
            if ht is None:
                errors.append(Diagnostic(idx, tok, f"-m expects an integer, got `{value}`"))
            else:
                p.hash_type = ht
        elif spec.long == "attack-mode":
            parsed_am = _parse_int(value, 16)
            if parsed_am is None:
                errors.append(Diagnostic(idx, tok, f"-a expects an integer, got `{value}`"))
            else:
                attack_mode = parsed_am
        else:
            ref = ResourceRef.parse(value)
            if ResourceRef.looks_explicit(value) and ref.explicit_id is None:
                errors.append(
                    Diagnostic(idx, tok, f"invalid reference `{value}` (expected @rule:<uuid>)")
                )
            else:
                p.rules.append(ref)

    if attack_mode is None:
        errors.append(Diagnostic(0, "-a", "missing required -a (attack mode)"))
    elif attack_mode in _SUPPORTED_MODES:
        p.attack_mode = attack_mode
    else:
        errors.append(
            Diagnostic(
                0,
                f"-a {attack_mode}",
                "full-custom supports -a 0 (wordlist), -a 1 (combinator), -a 3 (mask), "
                "-a 6 (hybrid wordlist+mask), -a 7 (hybrid mask+wordlist)",
            )
        )
    am = p.attack_mode
    semi = validate(rest, am if am is not None else 0)
    errors.extend(semi.errors)
    p.extra_args = semi.normalized
    if p.rules and am is not None and am != 0:
        errors.append(
            Diagnostic(0, "-r", "rules (-r) apply only to a straight wordlist attack (-a 0)")
        )

    def dict_at(n: int) -> ResourceRef | None:
        if n >= len(positionals):
            return None
        idx, raw = positionals[n]
        ref = ResourceRef.parse(raw)
        if ResourceRef.looks_explicit(raw) and ref.explicit_id is None:
            errors.append(
                Diagnostic(idx, raw, "invalid reference (expected @wordlist:<uuid>)")
            )
            return None
        return ref

    def mask_at(n: int) -> str | None:
        return positionals[n][1] if n < len(positionals) else None

    if am is not None:
        want, message = _ARITY[am]
        if len(positionals) != want:
            errors.append(Diagnostic(0, "(positionals)", message))
        if am in (0, 1, 6):
            p.wordlist = dict_at(0)
        if am == 1:
            p.wordlist2 = dict_at(1)
        if am in (3, 7):
            p.mask = mask_at(0)
        if am == 6:
            p.mask = mask_at(1)
        if am == 7:
            p.wordlist = dict_at(1)
    p.ok = not errors
    return p
