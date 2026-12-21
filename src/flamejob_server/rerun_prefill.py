"""Pure helpers for re-running, extending and tracing jobs.

Port of ``rerun_prefill.rs`` (v2.7.3): merge overrides onto a parent's config, the
mask charset model and preview keyspace, the anti-redundancy length extension, the
``-O`` length warning, the per-attack input check, and lineage ordering.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from uuid import UUID

from flamejob_api.schemas import ArgMode, JobConfig

# u128 ceiling, to faithfully reproduce the Rust ``checked_mul``/``checked_add``
# overflow semantics (Python ints are unbounded; the preview K must still report
# "indeterminate" where the Rust u128 product would overflow).
_U128_MAX = (1 << 128) - 1


# ===========================================================================
# 1. Override-merge
# ===========================================================================


@dataclass
class RerunOverrides:
    """The re-run request body as **override intent only**. Every field is optional:
    a value replaces the parent's, ``None`` inherits it. There is deliberately NO
    field naming a target agent/pool/group — the server re-derives eligibility."""

    attack_mode: int | None = None
    mask: str | None = None
    arg_mode: ArgMode | None = None
    custom_raw: str | None = None
    wordlist_file_id: UUID | None = None
    wordlist_file_id2: UUID | None = None
    # When not ``None``, replaces the parent's ``extra_args`` wholesale.
    extra_args: list[str] | None = None


def merge_config(
    parent: JobConfig, parent_attack_mode: int, ov: RerunOverrides
) -> tuple[JobConfig, int]:
    """Build the clone's ``(JobConfig, attack_mode)`` by seeding from the parent then
    applying overrides. Pure; performs no validation (the handler re-runs ``hcargs``).

    Files are reused by id; a re-run never re-uploads. A burst policy is not inherited.
    """
    attack_mode = ov.attack_mode if ov.attack_mode is not None else parent_attack_mode
    wl2 = ov.wordlist_file_id2 if ov.wordlist_file_id2 is not None else parent.wordlist_file_id2
    extra = list(ov.extra_args) if ov.extra_args is not None else list(parent.extra_args)
    cfg = JobConfig(
        wordlist_file_id=(
            ov.wordlist_file_id if ov.wordlist_file_id is not None else parent.wordlist_file_id
        ),
        wordlist_file_id2=wl2,
        rule_file_ids=list(parent.rule_file_ids),
        mask=ov.mask if ov.mask is not None else parent.mask,
        extra_args=extra,
        custom_raw=ov.custom_raw if ov.custom_raw is not None else parent.custom_raw,
        arg_mode=ov.arg_mode if ov.arg_mode is not None else parent.arg_mode,
        fanout=parent.fanout,
        burst=None,
    )
    return cfg, attack_mode


# ===========================================================================
# 2. Mask charset model + keyspace (preview K)
# ===========================================================================


class MaskKind(str, Enum):
    BUILTIN = "builtin"
    CUSTOM = "custom"
    LITERAL = "literal"


@dataclass(frozen=True)
class MaskToken:
    """One parsed mask position.

    ``BUILTIN`` carries the charset code char (``l u d s a h H b``); ``CUSTOM``
    carries the custom-charset number (1..4); ``LITERAL`` carries the literal char.
    """

    kind: MaskKind
    char: str = ""
    num: int = 0


def builtin_cardinality(code: str) -> int | None:
    """Cardinality of a hashcat built-in charset; ``None`` for an unrecognised code."""
    return {
        "l": 26,
        "u": 26,
        "d": 10,
        "s": 33,  # 32 printable specials + space
        "a": 95,  # ?l?u?d?s
        "h": 16,
        "H": 16,
        "b": 256,
    }.get(code)


def parse_mask(mask: str) -> list[MaskToken]:
    """Tokenize a hashcat mask. ``?x`` with a known code is a charset, ``?1..?4`` a
    custom charset, ``??`` a literal ``?``; anything else a literal char."""
    out: list[MaskToken] = []
    chars = list(mask)
    i = 0
    n = len(chars)
    while i < n:
        c = chars[i]
        i += 1
        if c == "?":
            if i >= n:
                out.append(MaskToken(kind=MaskKind.LITERAL, char="?"))
                continue
            nxt = chars[i]
            i += 1
            if nxt == "?":
                out.append(MaskToken(kind=MaskKind.LITERAL, char="?"))
            elif nxt in "1234":
                out.append(MaskToken(kind=MaskKind.CUSTOM, num=int(nxt)))
            elif builtin_cardinality(nxt) is not None:
                out.append(MaskToken(kind=MaskKind.BUILTIN, char=nxt))
            else:
                # `?` + unknown code: two literals, faithful to hashcat's parse.
                out.append(MaskToken(kind=MaskKind.LITERAL, char="?"))
                out.append(MaskToken(kind=MaskKind.LITERAL, char=nxt))
        else:
            out.append(MaskToken(kind=MaskKind.LITERAL, char=c))
    return out


def mask_position_count(mask: str) -> int:
    """Number of candidate positions in a mask (hashcat's length for one length)."""
    return len(parse_mask(mask))


def mask_keyspace(mask: str, custom_cards: tuple[int, int, int, int]) -> int | None:
    """Preview keyspace K for a single-length mask: the product of per-position
    cardinalities. ``None`` when a custom charset is undefined, or when the product
    would overflow the Rust ``u128`` (so the preview defers to hashcat ``--keyspace``).
    """
    k = 1
    for t in parse_mask(mask):
        if t.kind == MaskKind.BUILTIN:
            card = builtin_cardinality(t.char)
            if card is None:
                return None
        elif t.kind == MaskKind.LITERAL:
            card = 1
        else:  # CUSTOM
            c = custom_cards[t.num - 1]
            if c == 0:
                return None
            card = c
        k *= card
        if k > _U128_MAX:
            return None
    return k


# ===========================================================================
# 3. Anti-redundancy transform (the key subtlety)
# ===========================================================================


# hashcat's longest candidate. Bounds the mask a request can make the server build.
MAX_EXTEND_LEN = 256


class ExtendStyle(str, Enum):
    """Which anti-redundancy form the operator asked for."""

    LENGTH_ONLY = "length_only"
    INCREMENT_FROM = "increment_from"


@dataclass
class AntiRedundancyPlan:
    """How a length extension avoids re-searching the parent's covered space.

    ``LENGTH_ONLY``: a fresh fixed-length mask covering ONLY the new length (no
    ``--increment``), so lengths ``<= parent_len`` are never re-emitted.
    ``INCREMENT_FROM``: ``--increment --increment-min <parent_len+1> --increment-max
    <new_len>`` so only lengths ``[parent_len+1, new_len]`` run.
    """

    style: ExtendStyle
    mask: str
    extra_args: list[str] = field(default_factory=list)
    increment_min: int | None = None
    increment_max: int | None = None


@dataclass
class ExtendPreview:
    plan: AntiRedundancyPlan
    # Preview keyspace covered by THIS re-run; ``None`` ⇒ indeterminate.
    new_keyspace: int | None
    provenance: str


def _render_token(t: MaskToken) -> str:
    if t.kind == MaskKind.BUILTIN:
        return f"?{t.char}"
    if t.kind == MaskKind.CUSTOM:
        return f"?{t.num}"
    if t.char == "?":
        return "??"
    return t.char


def _pow_sig(unit: MaskToken, length: int) -> str:
    if unit.kind == MaskKind.BUILTIN:
        c = builtin_cardinality(unit.char) or 0
        return f"{c}^{length}"
    if unit.kind == MaskKind.LITERAL:
        return f"1^{length}"
    return f"|?{unit.num}|^{length}"


def _sum_pow_range(base: int, lo: int, hi: int) -> int | None:
    """Sum of ``base**length`` for length in ``[lo, hi]``; ``None`` on u128 overflow."""
    total = 0
    for length in range(lo, hi + 1):
        p = 1
        for _ in range(length):
            p *= base
            if p > _U128_MAX:
                return None
        total += p
        if total > _U128_MAX:
            return None
    return total


def plan_length_extension(
    parent_mask: str,
    new_len: int,
    style: ExtendStyle,
    custom_cards: tuple[int, int, int, int],
    parent_job_display: str,
) -> ExtendPreview:
    """Build a length extension of a **uniform** mask from its length to ``new_len``.

    Produces the length-only mask (no increment) or the increment-from form, and the
    preview K for exactly the covered region. Never auto-emits ``--skip``.

    Raises :class:`ValueError` when the parent mask is non-uniform, empty, or
    ``new_len <= parent_len`` (not an extension).
    """
    toks = parse_mask(parent_mask)
    if not toks:
        raise ValueError("parent mask is empty")
    parent_len = len(toks)
    if new_len <= parent_len:
        raise ValueError(
            f"new length {new_len} must be greater than the parent's {parent_len} to extend"
        )
    unit = toks[0]
    if not all(t == unit for t in toks):
        raise ValueError("parent mask is not uniform; supply an explicit mask override to extend")
    if new_len > MAX_EXTEND_LEN:
        raise ValueError(f"new length {new_len} is longer than hashcat's {MAX_EXTEND_LEN} limit")
    new_mask = _render_token(unit) * new_len

    parent_k = mask_keyspace(parent_mask, custom_cards)
    if parent_k is not None:
        parent_prov = f"{_pow_sig(unit, parent_len)} = {parent_k}"
    else:
        parent_prov = "an operator-defined keyspace"
    provenance = f"derived from job {parent_job_display}; that job searched keyspace {parent_prov}"

    if style == ExtendStyle.LENGTH_ONLY:
        return ExtendPreview(
            plan=AntiRedundancyPlan(style=ExtendStyle.LENGTH_ONLY, mask=new_mask, extra_args=[]),
            new_keyspace=mask_keyspace(new_mask, custom_cards),
            provenance=provenance,
        )
    # INCREMENT_FROM.
    imin = parent_len + 1
    imax = new_len
    if unit.kind == MaskKind.BUILTIN:
        per_card = builtin_cardinality(unit.char)
    elif unit.kind == MaskKind.LITERAL:
        per_card = 1
    else:
        c = custom_cards[unit.num - 1]
        per_card = c if c != 0 else None
    new_keyspace = _sum_pow_range(per_card, imin, imax) if per_card is not None else None
    return ExtendPreview(
        plan=AntiRedundancyPlan(
            style=ExtendStyle.INCREMENT_FROM,
            mask=new_mask,
            increment_min=imin,
            increment_max=imax,
            extra_args=[
                "--increment",
                "--increment-min",
                str(imin),
                "--increment-max",
                str(imax),
            ],
        ),
        new_keyspace=new_keyspace,
        provenance=provenance,
    )


# ===========================================================================
# 4. `-O` / --optimized-kernel-enable candidate-length cap (warning, never block)
# ===========================================================================

# Default per-mode optimized-kernel password-length cap in bytes. hashcat prints
# the real limit in the run banner; most modes are ~55 under -O.
DEFAULT_O_CAP_BYTES = 55


def mode_cap_bytes(hash_type: int | None) -> int:
    """The far-lower optimized caps for the special modes; else ``DEFAULT_O_CAP_BYTES``."""
    if hash_type == 3000:  # LM
        return 7
    if hash_type in (1500, 14000):  # descrypt / DES collider-ish
        return 8
    return DEFAULT_O_CAP_BYTES


def optimized_cap_warning(
    attack_mode: int,
    mask: str | None,
    optimized_enabled: bool,
    hash_type: int | None,
) -> str | None:
    """Whether enabling ``-O`` should surface a warning; ``None`` to stay quiet.

    Never an error — ``-O`` is a Tuning flag. ``-a 3`` warns only if the mask's
    position count exceeds the cap; wordlist/hybrid warns whenever ``-O`` is on
    (candidate length is data-dependent).
    """
    if not optimized_enabled:
        return None
    cap = mode_cap_bytes(hash_type)
    if attack_mode == 3:
        length = mask_position_count(mask) if mask is not None else 0
        if length > cap:
            return (
                f"-O/--optimized-kernel-enable caps candidate length near {cap} bytes for this "
                f"mode, but the mask is {length} positions — hashcat may refuse or silently skip "
                "longer candidates. Check the run banner's actual limit."
            )
        return None
    return (
        f"-O/--optimized-kernel-enable is on with a wordlist/hybrid attack (-a {attack_mode}); "
        f"candidate length is data-dependent and words longer than ~{cap} bytes may be skipped "
        "under the optimized kernel. Consider dropping -O if the corpus has long candidates."
    )


# ===========================================================================
# 5. Per-attack input check (submit and re-run)
# ===========================================================================


@dataclass(frozen=True)
class AvailableResources:
    has_wordlist1: bool
    has_wordlist2: bool
    has_mask: bool


# attack mode -> (needs wordlist, needs second wordlist, needs mask)
ATTACK_INPUTS: dict[int, tuple[bool, bool, bool]] = {
    0: (True, False, False),
    1: (True, True, False),
    3: (False, False, True),
    6: (True, False, True),
    7: (True, False, True),
}


def check_attack_inputs(
    attack_mode: int, avail: AvailableResources, has_rules: bool
) -> str | None:
    """The reason a job's inputs don't fit its attack mode, or ``None`` when they do."""
    needs = ATTACK_INPUTS.get(attack_mode)
    if needs is None:
        return f"unsupported attack mode -a {attack_mode} (use 0, 1, 3, 6 or 7)"
    w1, w2, mask = needs
    if w1 and not avail.has_wordlist1:
        return f"-a {attack_mode} needs a wordlist (wordlist_file_id)"
    if w2 and not avail.has_wordlist2:
        return f"-a {attack_mode} needs a second wordlist (wordlist_file_id2)"
    if mask and not avail.has_mask:
        return f"-a {attack_mode} needs a mask"
    if has_rules and attack_mode != 0:
        return (
            "rule files can only be used with a wordlist attack (-a 0), "
            f"not -a {attack_mode}"
        )
    return None


def exclude_agents(candidates: list[UUID], excluded: list[UUID]) -> list[UUID]:
    barred = set(excluded)
    return [a for a in candidates if a not in barred]


# ===========================================================================
# 6. Lineage ancestry ordering (pure part of GET /jobs/{id}/lineage)
# ===========================================================================


def order_ancestry(start: UUID, parent_of: dict[UUID, UUID | None]) -> list[UUID]:
    """Order a parent-chain newest (the start job) first, walking
    ``parent_of[child] = parent`` to the root. A cycle is bounded by ``visited`` so
    this always terminates."""
    chain: list[UUID] = []
    visited: set[UUID] = set()
    cur: UUID | None = start
    while cur is not None:
        if cur in visited:
            break  # cycle guard
        visited.add(cur)
        chain.append(cur)
        cur = parent_of.get(cur)
    return chain
