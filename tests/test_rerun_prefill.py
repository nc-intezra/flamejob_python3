"""Unit tests for the re-run pure helpers — ports of ``phase1_rerun_tests.rs``.

Pure, clock-free, no DB. The SplitMix64 idiom (dependency-free PRNG) drives the
randomized override-merge property test, exactly as the Rust suite.
"""

from __future__ import annotations

from uuid import uuid4

import pytest

from flamejob_api.schemas import ArgMode, JobConfig
from flamejob_server.rerun_prefill import (
    AvailableResources,
    ExtendStyle,
    RerunOverrides,
    SecondResource,
    check_mode_escalation,
    mask_keyspace,
    merge_config,
    optimized_cap_warning,
    order_ancestry,
    plan_length_extension,
    second_resource_for,
)

_NO_CARDS = (0, 0, 0, 0)


class _SplitMix64:
    """Deterministic, dependency-free PRNG (matches the Rust test idiom)."""

    _MASK = (1 << 64) - 1

    def __init__(self, seed: int) -> None:
        self._s = seed & self._MASK

    def next(self) -> int:
        self._s = (self._s + 0x9E3779B97F4A7C15) & self._MASK
        z = self._s
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & self._MASK
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & self._MASK
        return z ^ (z >> 31)

    def below(self, n: int) -> int:
        return self.next() % n

    def boolean(self) -> bool:
        return self.next() & 1 == 1


def _parent_mask_cfg(mask: str, extra: list[str]) -> JobConfig:
    return JobConfig(mask=mask, extra_args=list(extra), arg_mode=ArgMode.STRUCTURED)


# ---- 1. Override-merge correctness ----


def test_merge_inherits_when_no_overrides() -> None:
    wl = uuid4()
    rule = uuid4()
    parent = JobConfig(
        wordlist_file_id=wl,
        rule_file_ids=[rule],
        mask="?a?a",
        extra_args=["-O"],
        arg_mode=ArgMode.SEMI_CUSTOM,
    )
    cfg, am = merge_config(parent, 3, RerunOverrides())
    assert am == 3
    assert cfg.wordlist_file_id == wl
    assert cfg.rule_file_ids == [rule]
    assert cfg.mask == "?a?a"
    assert cfg.extra_args == ["-O"]
    assert cfg.arg_mode == ArgMode.SEMI_CUSTOM


def test_merge_applies_overrides_and_keeps_resource_uuids() -> None:
    wl = uuid4()
    wl2 = uuid4()
    parent = _parent_mask_cfg("?d?d?d", ["--increment"])
    parent.wordlist_file_id = wl
    ov = RerunOverrides(
        attack_mode=1,
        mask="?l?l?l?l",
        wordlist_file_id2=wl2,
        extra_args=["--kernel-accel", "2"],
    )
    cfg, am = merge_config(parent, 3, ov)
    assert am == 1
    assert cfg.mask == "?l?l?l?l"
    assert cfg.wordlist_file_id == wl  # reused, not re-uploaded
    assert cfg.wordlist_file_id2 == wl2  # added by override
    assert cfg.extra_args == ["--kernel-accel", "2"]


def test_merge_property_idempotent_and_total_under_random_overrides() -> None:
    rng = _SplitMix64(0xFEEDFACEC0FFEE01)
    for _ in range(2000):
        parent = JobConfig(
            wordlist_file_id=uuid4() if rng.boolean() else None,
            wordlist_file_id2=uuid4() if rng.boolean() else None,
            rule_file_ids=[uuid4() for _ in range(rng.below(3))],
            mask="?a?a?a" if rng.boolean() else None,
            extra_args=["-O"] if rng.boolean() else [],
            arg_mode=ArgMode.STRUCTURED,
        )
        pam = rng.below(8)

        # Identity.
        id_cfg, id_am = merge_config(parent, pam, RerunOverrides())
        assert id_am == pam
        assert id_cfg.wordlist_file_id == parent.wordlist_file_id
        assert id_cfg.mask == parent.mask
        assert id_cfg.extra_args == parent.extra_args

        # Random override, applied once vs twice.
        ov = RerunOverrides(
            attack_mode=rng.below(8) if rng.boolean() else None,
            mask="?l?l" if rng.boolean() else None,
            extra_args=["--slow-candidates"] if rng.boolean() else None,
        )
        once, am1 = merge_config(parent, pam, ov)
        twice, am2 = merge_config(once, am1, ov)
        assert am1 == am2
        assert once.mask == twice.mask
        assert once.extra_args == twice.extra_args
        assert once.wordlist_file_id == twice.wordlist_file_id


# ---- 2. Anti-redundancy transform ----


def test_extend_6_to_7_produces_length_7_only_mask_and_k_95pow7() -> None:
    prev = plan_length_extension("?a?a?a?a?a?a", 7, ExtendStyle.LENGTH_ONLY, _NO_CARDS, "#42")
    assert prev.plan.style == ExtendStyle.LENGTH_ONLY
    assert prev.plan.mask == "?a?a?a?a?a?a?a"
    assert prev.plan.extra_args == []
    assert prev.new_keyspace == 95**7 == 69_833_729_609_375
    assert "#42" in prev.provenance
    assert "95^6" in prev.provenance


def test_length_only_is_not_increment_max_7() -> None:
    prev = plan_length_extension("?a?a?a?a?a?a", 7, ExtendStyle.LENGTH_ONLY, _NO_CARDS, "#1")
    assert not any("increment" in a for a in prev.plan.extra_args)
    sum_1_7 = sum(95**n for n in range(1, 8))
    assert prev.new_keyspace != sum_1_7
    assert prev.new_keyspace == 95**7


def test_increment_from_covers_only_new_lengths() -> None:
    prev = plan_length_extension("?a?a?a?a?a?a", 8, ExtendStyle.INCREMENT_FROM, _NO_CARDS, "#7")
    assert prev.plan.style == ExtendStyle.INCREMENT_FROM
    assert prev.plan.mask == "?a?a?a?a?a?a?a?a"
    assert prev.plan.increment_min == 7
    assert prev.plan.increment_max == 8
    assert prev.plan.extra_args == ["--increment", "--increment-min", "7", "--increment-max", "8"]
    assert prev.new_keyspace == 95**7 + 95**8


def test_extend_rejects_non_uniform_and_non_extension() -> None:
    for args in [
        ("?a?d?a", 5),
        ("?a?a?a", 3),
        ("?a?a?a", 2),
        ("", 3),
    ]:
        with pytest.raises(ValueError):
            plan_length_extension(args[0], args[1], ExtendStyle.LENGTH_ONLY, _NO_CARDS, "#1")


def test_mask_keyspace_builtins_and_literals_and_overflow() -> None:
    assert mask_keyspace("?d?d?d", _NO_CARDS) == 1000
    assert mask_keyspace("?l?l", _NO_CARDS) == 676
    assert mask_keyspace("?a", _NO_CARDS) == 95
    assert mask_keyspace("Pass?d?d", _NO_CARDS) == 100
    assert mask_keyspace("?1?1", _NO_CARDS) is None
    assert mask_keyspace("?1?1", (62, 0, 0, 0)) == 62 * 62
    assert mask_keyspace("?b" * 20, _NO_CARDS) is None  # 256^20 > u128::MAX


# ---- 3. `-O` cap warning ----


def test_optimized_cap_silent_for_short_mask() -> None:
    assert optimized_cap_warning(3, "?a?a?a?a?a?a?a", True, 0) is None
    assert optimized_cap_warning(3, "?a" * 80, False, 0) is None  # -O off


def test_optimized_cap_fires_past_cap() -> None:
    assert optimized_cap_warning(3, "?a" * 60, True, 0) is not None
    assert optimized_cap_warning(3, "?a?a?a?a?a?a?a?a", True, 3000) is not None  # LM, 8 > cap 7
    assert optimized_cap_warning(3, "?a?a?a?a?a?a?a", True, 3000) is None  # LM at cap 7


def test_optimized_cap_warns_on_wordlist_hybrid_escalation() -> None:
    assert optimized_cap_warning(0, None, True, 0) is not None
    assert optimized_cap_warning(6, "?d?d", True, 0) is not None
    assert optimized_cap_warning(0, None, False, 0) is None


# ---- 4. Mode-escalation arity ----


def test_escalation_requires_second_wordlist_for_combinator() -> None:
    no2 = AvailableResources(has_wordlist1=True, has_wordlist2=False, has_mask=True)
    has2 = AvailableResources(has_wordlist1=True, has_wordlist2=True, has_mask=True)
    assert check_mode_escalation(1, no2) is not None  # -a 1 needs dict2
    assert check_mode_escalation(1, has2) is None
    assert check_mode_escalation(7, no2) is not None  # -a 7 needs dict2 slot
    assert check_mode_escalation(7, has2) is None


def test_escalation_hybrid_6_requires_mask_and_wordlist() -> None:
    no_mask = AvailableResources(has_wordlist1=True, has_wordlist2=False, has_mask=False)
    assert check_mode_escalation(6, no_mask) is not None  # -a 6 needs a mask
    with_mask = AvailableResources(has_wordlist1=True, has_wordlist2=False, has_mask=True)
    assert check_mode_escalation(6, with_mask) is None
    bare = AvailableResources(has_wordlist1=False, has_wordlist2=False, has_mask=False)
    assert check_mode_escalation(0, bare) is not None  # -a 0 needs a wordlist
    assert check_mode_escalation(3, bare) is None  # -a 3 mask never needs a dict


def test_second_resource_mapping_matches_order_positionals_arity() -> None:
    assert second_resource_for(0) == SecondResource.NONE
    assert second_resource_for(3) == SecondResource.NONE
    assert second_resource_for(1) == SecondResource.WORDLIST
    assert second_resource_for(6) == SecondResource.MASK
    assert second_resource_for(7) == SecondResource.WORDLIST


# ---- 5. Lineage-chain walk ----


def test_lineage_walk_orders_newest_to_root() -> None:
    root, mid, leaf = uuid4(), uuid4(), uuid4()
    parent_of = {leaf: mid, mid: root, root: None}
    assert order_ancestry(leaf, parent_of) == [leaf, mid, root]
    assert order_ancestry(mid, parent_of) == [mid, root]
    assert order_ancestry(root, parent_of) == [root]


def test_lineage_walk_is_cycle_safe() -> None:
    a, b = uuid4(), uuid4()
    parent_of = {a: b, b: a}  # pathological cycle; walk must still halt
    assert order_ancestry(a, parent_of) == [a, b]
