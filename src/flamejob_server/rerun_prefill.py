"""flamejob v2.7.0 Phase 1 — pure helpers for re-run / extend (clone-with-overrides).

Pure port of ``crates/flamejob-server/src/rerun_prefill.rs``. Everything here is
**pure** (no clock, no DB, no FastAPI, no GPU), mirroring the posture of
:mod:`flamejob_server.fairness` / :mod:`flamejob_server.preempt`: the (deferred)
re-run handler composes these, and the server re-runs the ``hcargs`` validator on
the result exactly as a normal submit. Keeping the transform / keyspace / cap /
arity logic here makes it unit-testable without a server or Postgres.

Key design facts carried from the research (build plan §Phase 1):

- hashcat's keyspace index resets per mask ⇒ there is NO valid parent ``--skip``
  offset for a re-run, and ``--skip`` / ``--limit`` are Managed/DENY in ``hcargs``.
  So anti-redundancy is a mask/increment transform, never an offset.
- The ``-O`` candidate-length cap is a WARNING surface, never a block.
- A mode change alters positional arity → the handler re-runs ``order_positionals``;
  the arity precondition check lives here.

**Mirror status:** these helpers are complete and tested, but the ``POST
/jobs/{id}/rerun`` / ``GET /jobs/{id}/lineage`` handlers that call them are
deferred until the port gains the shared submit core and the ``hcargs`` validator
(its ``job_args`` today is only the FJ-004 allowlist). See the PR gap report.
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
    wordlist_file_id2: UUID | None = None
    # When not ``None``, replaces the parent's ``extra_args`` wholesale.
    extra_args: list[str] | None = None


def merge_config(
    parent: JobConfig, parent_attack_mode: int, ov: RerunOverrides
) -> tuple[JobConfig, int]:
    """Build the clone's ``(JobConfig, attack_mode)`` by seeding from the parent then
    applying overrides. Pure; performs no validation (the handler re-runs ``hcargs``).

    Resource UUIDs (``wordlist_file_id``, ``rule_file_ids``) are reused from the
    parent unchanged — a re-run never re-uploads (the body can only *add* a second
    wordlist via ``wordlist_file_id2``).
    """
    attack_mode = ov.attack_mode if ov.attack_mode is not None else parent_attack_mode
    wl2 = ov.wordlist_file_id2 if ov.wordlist_file_id2 is not None else parent.wordlist_file_id2
    extra = list(ov.extra_args) if ov.extra_args is not None else list(parent.extra_args)
    cfg = JobConfig(
        wordlist_file_id=parent.wordlist_file_id,
        wordlist_file_id2=wl2,
        rule_file_ids=list(parent.rule_file_ids),
        mask=ov.mask if ov.mask is not None else parent.mask,
        extra_args=extra,
        custom_raw=ov.custom_raw if ov.custom_raw is not None else parent.custom_raw,
        arg_mode=ov.arg_mode if ov.arg_mode is not None else parent.arg_mode,
        fanout=parent.fanout,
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
# 5. Mode-escalation arity precondition
# ===========================================================================


class SecondResource(str, Enum):
    NONE = "none"
    WORDLIST = "wordlist"
    MASK = "mask"


def second_resource_for(attack_mode: int) -> SecondResource:
    """The second-positional requirement for an attack mode. Mirrors the arity baked
    into ``flamejob_core::order_positionals``."""
    if attack_mode == 1:
        return SecondResource.WORDLIST  # combinator: dict2
    if attack_mode == 6:
        return SecondResource.MASK  # hybrid dict+mask
    if attack_mode == 7:
        return SecondResource.WORDLIST  # hybrid mask+dict (dict is the 2nd slot)
    return SecondResource.NONE  # 0 wordlist, 3 mask


@dataclass(frozen=True)
class AvailableResources:
    has_wordlist1: bool
    has_wordlist2: bool
    has_mask: bool


def check_mode_escalation(new_attack_mode: int, avail: AvailableResources) -> str | None:
    """Check a mode escalation has the resources its new arity requires. Returns an
    error message naming exactly what is missing (the handler maps it to 400), or
    ``None`` when the escalation is satisfiable."""
    if new_attack_mode in (0, 1, 6, 7) and not avail.has_wordlist1:
        return (
            f"-a {new_attack_mode} requires a wordlist (wordlist_file_id); the parent had "
            "none — supply one or choose a mask attack"
        )
    second = second_resource_for(new_attack_mode)
    if second == SecondResource.WORDLIST and not avail.has_wordlist2:
        return (
            f"-a {new_attack_mode} needs a second wordlist — supply wordlist_file_id2 in "
            "the re-run body"
        )
    if second == SecondResource.MASK and not avail.has_mask:
        return (
            f"-a {new_attack_mode} is a hybrid attack and needs a mask — supply mask in "
            "the re-run body"
        )
    return None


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
