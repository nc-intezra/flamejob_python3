"""Unit tests for the reservoir model — ports of ``reservoir.rs``'s tests.

Pure, clock-free, no DB. Mirrors the Rust ``#[cfg(test)] mod tests`` 1:1.
"""

from __future__ import annotations

from uuid import uuid4

from flamejob_server.reservoir import (
    CoverageSet,
    InFlight,
    KeyRange,
    Reservoir,
    ceil_div,
    chunk_len,
)

_U64_MAX = (1 << 64) - 1


def _id() -> object:
    return uuid4()


# --- ceil_div -------------------------------------------------------------


def test_ceil_div_basics_and_zero() -> None:
    assert ceil_div(0, 5) == 0
    assert ceil_div(1, 5) == 1
    assert ceil_div(5, 5) == 1
    assert ceil_div(6, 5) == 2
    assert ceil_div(10, 5) == 2
    assert ceil_div(11, 5) == 3
    assert ceil_div(10, 0) == 0
    assert ceil_div(0, 0) == 0


def test_ceil_div_large_values() -> None:
    assert ceil_div(_U64_MAX, 1) == _U64_MAX
    assert ceil_div(_U64_MAX, 2) == (_U64_MAX // 2) + 1
    assert ceil_div(_U64_MAX - 1, _U64_MAX) == 1


# --- chunk_len ------------------------------------------------------------


def test_chunk_len_clamps_to_floor_and_ceiling() -> None:
    assert chunk_len(100, 10, 100, 5000) == 1000
    assert chunk_len(1, 10, 100, 5000) == 100
    assert chunk_len(1_000_000, 10, 100, 5000) == 5000


def test_chunk_len_zero_rate_is_floor() -> None:
    assert chunk_len(0, 900, 64, 1 << 20) == 64
    # A huge product clamps down to max_len (no overflow in Python).
    assert chunk_len(_U64_MAX, _U64_MAX, 1, 10_000) == 10_000


# --- KeyRange -------------------------------------------------------------


def test_keyrange_len_empty_contains() -> None:
    r = KeyRange.new(10, 30)
    assert r.length() == 20
    assert not r.is_empty()
    assert r.contains(10)
    assert r.contains(29)
    assert not r.contains(30)
    assert not r.contains(9)
    e = KeyRange.new(5, 5)
    assert e.is_empty()
    assert e.length() == 0
    inv = KeyRange.new(30, 10)
    assert inv.is_empty()
    assert inv.length() == 0


def test_keyrange_intersect() -> None:
    a = KeyRange.new(0, 100)
    b = KeyRange.new(50, 150)
    assert a.intersect(b) == KeyRange.new(50, 100)
    assert a.intersect(KeyRange.new(100, 200)) is None
    assert a.intersect(KeyRange.new(100, 101)) is None


# --- CoverageSet ----------------------------------------------------------


def test_coverage_add_merges_and_is_idempotent() -> None:
    c = CoverageSet()
    c.add(KeyRange.new(0, 10))
    c.add(KeyRange.new(20, 30))
    assert c.covered_len() == 20
    assert len(c.ranges) == 2
    c.add(KeyRange.new(10, 20))  # bridge the gap
    assert len(c.ranges) == 1
    assert c.ranges[0] == KeyRange.new(0, 30)
    assert c.covered_len() == 30
    c.add(KeyRange.new(5, 25))  # already covered → no-op
    assert len(c.ranges) == 1
    assert c.covered_len() == 30
    c.add(KeyRange.new(40, 40))  # empty add → no-op
    assert len(c.ranges) == 1


def test_coverage_absorbs_multiple_overlapping() -> None:
    c = CoverageSet()
    c.add(KeyRange.new(0, 10))
    c.add(KeyRange.new(20, 30))
    c.add(KeyRange.new(40, 50))
    c.add(KeyRange.new(5, 45))  # spans all three
    assert len(c.ranges) == 1
    assert c.ranges[0] == KeyRange.new(0, 50)


def test_coverage_contains_range_and_gaps() -> None:
    c = CoverageSet()
    c.add(KeyRange.new(0, 10))
    c.add(KeyRange.new(20, 30))
    assert c.contains_range(KeyRange.new(0, 10))
    assert c.contains_range(KeyRange.new(2, 8))
    assert not c.contains_range(KeyRange.new(0, 11))
    assert not c.contains_range(KeyRange.new(5, 25))
    assert c.contains_range(KeyRange.new(7, 7))
    assert c.gaps_within(KeyRange.new(0, 30)) == [KeyRange.new(10, 20)]
    assert c.gaps_within(KeyRange.new(0, 40)) == [KeyRange.new(10, 20), KeyRange.new(30, 40)]


def test_coverage_is_full() -> None:
    c = CoverageSet()
    assert c.is_full(0)
    assert not c.is_full(10)
    c.add(KeyRange.new(0, 10))
    assert c.is_full(10)
    assert not c.is_full(11)


# --- Reservoir.draw -------------------------------------------------------


def test_draw_advances_hw_and_records_chunk() -> None:
    r = Reservoir.new(1000)
    assert r.reservoir_len() == 1000
    assert r.has_reservoir()
    a = _id()
    c = r.draw(a, 10, 20, 50, 500)
    assert c is not None
    assert c.range == KeyRange.new(0, 200)
    assert c.progress_offset == 0
    assert not c.speculative
    assert c.parent is None
    assert r.dispatch_hw == 200
    assert r.reservoir_len() == 800
    assert len(r.in_flight) == 1
    c2 = r.draw(_id(), 10, 20, 50, 500)
    assert c2 is not None
    assert c2.range == KeyRange.new(200, 400)
    assert r.dispatch_hw == 400


def test_draw_clamps_last_chunk_to_reservoir_len() -> None:
    r = Reservoir.new(150)
    c = r.draw(_id(), 100, 10, 1, 100_000)
    assert c is not None
    assert c.range == KeyRange.new(0, 150)
    assert r.dispatch_hw == 150
    assert not r.has_reservoir()
    assert r.draw(_id(), 100, 10, 1, 100_000) is None


def test_draw_on_empty_keyspace_is_none() -> None:
    r = Reservoir.new(0)
    assert not r.has_reservoir()
    assert r.draw(_id(), 10, 10, 1, 10) is None


# --- update_progress ------------------------------------------------------


def test_update_progress_is_monotonic_and_clamped() -> None:
    r = Reservoir.new(1000)
    a = _id()
    r.draw(a, 10, 20, 200, 200)  # range [0,200)
    r.update_progress(a, 50)
    assert r.in_flight[0].progress_offset == 50
    r.update_progress(a, 30)  # stale → ignored
    assert r.in_flight[0].progress_offset == 50
    r.update_progress(a, 9999)  # clamped to range.end
    assert r.in_flight[0].progress_offset == 200
    r.update_progress(_id(), 10)  # unknown id → no-op
    assert r.in_flight[0].progress_offset == 200


# --- mark_exhausted / complete / cancel -----------------------------------


def test_mark_exhausted_is_idempotent_and_merges() -> None:
    r = Reservoir.new(1000)
    r.mark_exhausted(KeyRange.new(0, 100))
    r.mark_exhausted(KeyRange.new(100, 200))
    r.mark_exhausted(KeyRange.new(50, 150))
    assert len(r.exhausted.ranges) == 1
    assert r.exhausted.covered_len() == 200
    r.mark_exhausted(KeyRange.new(0, 200))
    assert r.exhausted.covered_len() == 200


def test_complete_exhausts_whole_range_and_removes() -> None:
    r = Reservoir.new(1000)
    a = _id()
    r.draw(a, 10, 20, 300, 300)  # [0,300)
    r.update_progress(a, 120)
    r.complete(a)
    assert r.exhausted.covered_len() == 300
    assert r.exhausted.contains_range(KeyRange.new(0, 300))
    assert not r.in_flight


def test_cancel_exhausts_only_searched_head() -> None:
    r = Reservoir.new(1000)
    a = _id()
    r.draw(a, 10, 20, 300, 300)  # [0,300)
    r.update_progress(a, 120)
    r.cancel(a)
    assert r.exhausted.covered_len() == 120
    assert r.exhausted.contains_range(KeyRange.new(0, 120))
    assert not r.exhausted.contains_range(KeyRange.new(0, 121))
    assert not r.in_flight


# --- plan_speculative -----------------------------------------------------


def test_plan_speculative_none_when_reservoir_nonempty() -> None:
    r = Reservoir.new(10_000)
    r.draw(_id(), 10, 20, 200, 200)
    assert r.has_reservoir()
    assert r.plan_speculative(_id(), 10, 20, 50, 500, 0.90) is None


def test_plan_speculative_carves_ahead_of_parent() -> None:
    r = Reservoir.new(1000)
    parent = _id()
    r.draw(parent, 1000, 1, 1000, 1000)  # one chunk [0,1000)
    assert not r.has_reservoir()
    r.update_progress(parent, 100)  # live cursor at 100, remaining 900
    spec = r.plan_speculative(_id(), 10, 20, 50, 500, 0.90)
    assert spec is not None
    assert spec.speculative
    assert spec.parent == parent
    assert spec.range == KeyRange.new(800, 1000)  # len=min(200,899)=200 → M=800
    assert spec.progress_offset == 800
    assert spec.range.start > 100
    r.insert_speculative(spec)
    assert r.carve_ahead_ok()


def test_plan_speculative_respects_shield() -> None:
    r = Reservoir.new(1000)
    parent = _id()
    r.draw(parent, 1000, 1, 1000, 1000)
    r.update_progress(parent, 50)
    r.mark_exhausted(KeyRange.new(0, 950))  # searched_fraction 0.95 >= 0.90
    assert r.searched_fraction() >= 0.90
    assert r.plan_speculative(_id(), 10, 20, 50, 500, 0.90) is None


def test_plan_speculative_none_when_no_room() -> None:
    r = Reservoir.new(1000)
    parent = _id()
    r.draw(parent, 1000, 1, 1000, 1000)
    r.update_progress(parent, 960)  # remaining 40 < min_len 50
    assert r.plan_speculative(_id(), 10, 20, 50, 500, 0.90) is None


def test_plan_speculative_ignores_speculative_parents() -> None:
    r = Reservoir.new(1000)
    r.dispatch_hw = 1000  # reservoir dry
    r.insert_speculative(
        InFlight(
            id=_id(),
            range=KeyRange.new(500, 1000),
            progress_offset=500,
            speculative=True,
            parent=_id(),
        )
    )
    assert r.plan_speculative(_id(), 10, 20, 50, 500, 0.90) is None


# --- invariants -----------------------------------------------------------


def test_covers_keyspace_holds_across_draws_and_retire() -> None:
    r = Reservoir.new(1000)
    assert r.covers_keyspace()
    a = _id()
    r.draw(a, 10, 30, 300, 300)
    assert r.covers_keyspace()
    r.complete(a)
    assert r.covers_keyspace()
    while r.has_reservoir():
        c = r.draw(_id(), 10, 30, 300, 300)
        assert c is not None
        r.complete(c.id)
    assert r.covers_keyspace()
    assert r.is_complete()


def test_searched_fraction_guards_zero_keyspace() -> None:
    r0 = Reservoir.new(0)
    assert r0.is_complete()
    assert r0.searched_fraction() == 1.0
    r = Reservoir.new(200)
    assert r.searched_fraction() == 0.0
    r.mark_exhausted(KeyRange.new(0, 100))
    assert r.searched_fraction() == 0.5


def test_remaining_chunks_signal() -> None:
    r = Reservoir.new(1000)
    assert r.remaining_chunks(300) == 4  # ceil(1000/300)
    r.draw(_id(), 10, 30, 300, 300)
    assert r.remaining_chunks(300) == 3  # ceil(700/300)
    assert r.remaining_chunks(0) == 0
