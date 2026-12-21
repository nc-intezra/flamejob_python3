"""Unit tests for the pure fill-pass planner + materialization (``fill_plan``).

Ports the wiring-level pure properties from ``reservoir_scheduler_tests.rs``:
fan-out width vs fairness (the build-plan §4 TOP RISK), the ``single`` opt-out,
eligibility bounding, the fairness ceiling, speculative re-slice gating, the
materialization round-trip, and the cold-rate fallback. Clock-free, no DB.
"""

from __future__ import annotations

from collections import deque
from uuid import UUID

from flamejob_api.schemas import FanoutMode
from flamejob_server.fairness import Quota
from flamejob_server.fill_plan import (
    JobSlot,
    Sizing,
    TaskRow,
    pick_rate,
    plan_fill_pass,
    reservoir_from_rows,
)
from flamejob_server.reservoir import InFlight, KeyRange, Reservoir

_SIZING = Sizing(target_secs=20, min_len=50, max_len=500)


def _uuid(n: int) -> UUID:
    return UUID(int=n)


def _minter() -> object:
    counter = {"n": 0x1000}

    def mint() -> UUID:
        counter["n"] += 1
        return UUID(int=counter["n"])

    return mint


def _agents(*ids: int, slots: int = 1) -> dict[UUID, int]:
    return {_uuid(i): slots for i in ids}


def _slot(
    job_int: int,
    *,
    keyspace: int = 100_000,
    group: str = "",
    priority: int = 100,
    created_at: int = 0,
    fanout: FanoutMode = FanoutMode.SPREAD,
    allowed: list[UUID] | None = None,
    rate: int = 10,
    pending: list[KeyRange] | None = None,
    reservoir: Reservoir | None = None,
    in_flight_seed: int = 0,
    reslice_ready: bool = False,
) -> JobSlot:
    return JobSlot(
        job_id=_uuid(job_int),
        group=group,
        priority=priority,
        created_at=created_at,
        fanout=fanout,
        allowed_agents=allowed,
        rate=rate,
        pending=deque(pending or []),
        reservoir=reservoir if reservoir is not None else Reservoir.new(keyspace),
        in_flight_seed=in_flight_seed,
        reslice_ready=reslice_ready,
    )


def test_spread_fans_out_to_all_free_slots() -> None:
    jobs = [_slot(1)]
    free = _agents(1, 2, 3)  # three agents, one slot each
    assigns = plan_fill_pass(jobs, free, {}, _SIZING, 0.90, capacity=8, mint=_minter())
    assert len(assigns) == 3
    assert len({a.agent_id for a in assigns}) == 3  # no agent assigned twice
    assert all(not a.speculative for a in assigns)


def test_single_caps_job_at_one_inflight() -> None:
    jobs = [_slot(1, fanout=FanoutMode.SINGLE)]
    free = _agents(1, 2, 3)
    assigns = plan_fill_pass(jobs, free, {}, _SIZING, 0.90, capacity=8, mint=_minter())
    assert len(assigns) == 1


def test_eligibility_is_respected_and_bounds_width() -> None:
    only_a = [_uuid(1)]
    jobs = [_slot(1, allowed=only_a)]
    free = _agents(1, 2, 3)  # but the job may only use agent 1
    assigns = plan_fill_pass(jobs, free, {}, _SIZING, 0.90, capacity=8, mint=_minter())
    assert len(assigns) == 1
    assert assigns[0].agent_id == _uuid(1)


def test_fairness_ceiling_bounds_group_width() -> None:
    # Two jobs in a ceiled group; the ceiling caps the group's in-flight at 1.
    jobs = [_slot(1, group="g"), _slot(2, group="g")]
    free = _agents(1, 2, 3, 4)
    quotas = {"g": Quota(weight=100.0, floor=0, ceil=1)}
    assigns = plan_fill_pass(jobs, free, quotas, _SIZING, 0.90, capacity=8, mint=_minter())
    assert len(assigns) == 1


def test_capacity_bounds_total_placements() -> None:
    jobs = [_slot(1, in_flight_seed=1)]  # one already in flight
    free = _agents(1, 2, 3)
    assigns = plan_fill_pass(jobs, free, {}, _SIZING, 0.90, capacity=2, mint=_minter())
    # capacity 2, seed 1 → room for exactly one more.
    assert len(assigns) == 1


def test_pending_rows_dispatched_before_draw() -> None:
    row = _uuid(77)
    jobs = [_slot(1, pending=[(row, KeyRange.new(0, 40))], keyspace=100_000)]
    free = _agents(1)
    assigns = plan_fill_pass(jobs, free, {}, _SIZING, 0.90, capacity=8, mint=_minter())
    assert len(assigns) == 1
    assert assigns[0].range == KeyRange.new(0, 40)  # the pending range, not a fresh draw
    assert not assigns[0].speculative
    # The existing row is re-run, not duplicated by a new one.
    assert assigns[0].adopt and assigns[0].chunk_id == row


def test_speculative_reslice_when_reservoir_dry() -> None:
    parent_id = _uuid(900)
    r = Reservoir.new(1000)
    r.dispatch_hw = 1000  # reservoir dry
    r.in_flight.append(InFlight(id=parent_id, range=KeyRange.new(0, 1000), progress_offset=100))
    jobs = [_slot(1, reservoir=r, reslice_ready=True, in_flight_seed=1)]
    free = _agents(2)
    assigns = plan_fill_pass(jobs, free, {}, _SIZING, 0.90, capacity=8, mint=_minter())
    assert len(assigns) == 1
    assert assigns[0].speculative
    assert assigns[0].parent == parent_id
    assert assigns[0].range.start > 100  # strictly ahead of the parent's progress (I2)


def test_no_speculation_without_reslice_ready() -> None:
    parent_id = _uuid(900)
    r = Reservoir.new(1000)
    r.dispatch_hw = 1000
    r.in_flight.append(InFlight(id=parent_id, range=KeyRange.new(0, 1000), progress_offset=100))
    jobs = [_slot(1, reservoir=r, reslice_ready=False, in_flight_seed=1)]
    free = _agents(2)
    assigns = plan_fill_pass(jobs, free, {}, _SIZING, 0.90, capacity=8, mint=_minter())
    assert assigns == []


# ---- materialization round-trip ----


def test_materialization_reconstructs_regions() -> None:
    rows = [
        TaskRow(id=_uuid(1), offset=0, length=300, progress=1.0, state="done"),
        TaskRow(id=_uuid(2), offset=300, length=300, progress=0.5, state="running"),
    ]
    r = reservoir_from_rows(rows, total_keyspace=1000)
    assert r.keyspace == 1000
    assert r.dispatch_hw == 600  # max(offset+len) over non-spec rows
    assert r.exhausted.contains_range(KeyRange.new(0, 300))
    assert len(r.in_flight) == 1
    assert r.in_flight[0].range == KeyRange.new(300, 600)
    assert r.in_flight[0].progress_offset == 450  # 300 + floor(300*0.5)
    assert r.covers_keyspace()  # done + running + reservoir[600,1000) == [0,1000)


def test_materialization_speculative_row_round_trips() -> None:
    rows = [
        TaskRow(id=_uuid(1), offset=0, length=1000, progress=0.1, state="running"),
        TaskRow(
            id=_uuid(2),
            offset=800,
            length=200,
            progress=0.0,
            state="running",
            speculative=True,
            parent_task_id=_uuid(1),
        ),
    ]
    r = reservoir_from_rows(rows, total_keyspace=1000)
    # dispatch_hw ignores the speculative row (only non-spec rows set the high-water).
    assert r.dispatch_hw == 1000
    spec = next(c for c in r.in_flight if c.speculative)
    assert spec.parent == _uuid(1)
    assert r.carve_ahead_ok()


# ---- cold-rate fallback ----


def test_pick_rate_uses_cold_default_then_observed() -> None:
    assert pick_rate(None, 64) == 64
    assert pick_rate(0, 64) == 64
    assert pick_rate(500, 64) == 500
    assert pick_rate(None, 0) == 1  # never zero → a draw always progresses
