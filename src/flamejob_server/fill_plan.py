"""Pure fan-out/fairness pass planner + reservoir materialization (Phase 2).

Pure port of the ``fill_plan`` module extracted in the Rust Phase-2 scheduler
wiring (``scheduler_wiring_v2.rs`` Part A). Clock-free and IO-free, beside
:mod:`flamejob_server.fairness` and :mod:`flamejob_server.reservoir` under the same
no-GPU/no-Postgres test posture.

- :func:`plan_fill_pass` — one ``fill_fleet`` pass: fairness (``select_job``) in the
  loop (never bypassed), per selected slot ``pending → reservoir draw → speculative
  re-slice``, bounded by per-agent free slots, server-derived eligibility, the
  ``single`` opt-out and ``capacity``. This is the testable core of the build-plan
  §4 TOP RISK (fan-out width vs fairness).
- :func:`reservoir_from_rows` — rebuild a job's :class:`~flamejob_server.reservoir.Reservoir`
  from its ``tasks`` rows (the pure core of the IO ``reservoir_for``).
- :func:`pick_rate` — the cold-rate sizing fallback.

**Mirror status:** this is the pure decision core. The IO shell that drives it (the
``_fill_fleet`` rewrite replacing ``plan_chunks``, snapshotting live state into
:class:`JobSlot` s, persisting each draw/carve in its own txn, and the clock-bound
``MIN_RUN_SECS``/cooldown guards) is deferred — see the PR gap report.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID

from flamejob_api.schemas import FanoutMode

from .fairness import Candidate, Quota, select_job
from .reservoir import ChunkId, InFlight, KeyRange, Reservoir


@dataclass(frozen=True)
class Sizing:
    """Target-duration sizing knobs (the ``Scheduler`` config fields), passed in so
    the planner stays config/clock-free."""

    target_secs: int
    min_len: int
    max_len: int


@dataclass
class JobSlot:
    """One job's materialized state for the pass."""

    job_id: UUID
    group: str
    priority: int
    created_at: int
    fanout: FanoutMode
    # Server-derived eligible agent set; ``None`` = unrestricted.
    allowed_agents: list[UUID] | None
    # Per-slot sizing rate (job EMA max, or the cold default: :func:`pick_rate`).
    rate: int
    # Existing ``pending`` task ranges to re-dispatch before any draw.
    pending: deque[KeyRange]
    # Materialized reservoir + in-flight (re-slice parents live here).
    reservoir: Reservoir
    # Chunks of this job already in flight at pass start.
    in_flight_seed: int
    # Whether the clock-bound D2 guards the IO shell owns currently permit a carve.
    reslice_ready: bool = False


@dataclass(frozen=True)
class Assignment:
    """One placement the pass decided: a ``range`` of ``job_id`` onto ``agent_id``."""

    job_id: UUID
    agent_id: UUID
    chunk_id: ChunkId
    range: KeyRange
    speculative: bool
    parent: ChunkId | None


@dataclass(frozen=True)
class TaskRow:
    """One ``tasks`` row, as read for materialization. ``speculative`` /
    ``parent_task_id`` are the 0015 columns; both default false/NULL so a pre-0015
    row reads as a plain reservoir chunk."""

    id: UUID
    offset: int
    length: int
    progress: float
    state: str
    speculative: bool = False
    parent_task_id: UUID | None = None


def _eligible_free(allowed: list[UUID] | None, free: dict[UUID, int]) -> int:
    """Free eligible slots — the ``min(eligible_free_slots, fair_share_budget)`` half."""
    if allowed is None:
        return sum(free.values())
    return sum(free.get(a, 0) for a in allowed)


def _pick_agent(allowed: list[UUID] | None, free: dict[UUID, int]) -> UUID | None:
    """Pick the eligible agent with a free slot (deterministic: lowest id)."""
    best: UUID | None = None
    candidates = free.keys() if allowed is None else allowed
    for a in candidates:
        if free.get(a, 0) > 0:
            best = a if best is None else min(best, a)
    return best


def _dec(free: dict[UUID, int], agent: UUID) -> None:
    if agent in free:
        free[agent] = max(free[agent] - 1, 0)


def _job_has_work(j: JobSlot) -> bool:
    return (
        len(j.pending) > 0
        or j.reservoir.has_reservoir()
        or (j.reslice_ready and any(not c.speculative for c in j.reservoir.in_flight))
    )


def _serve_one(
    job: JobSlot,
    free: dict[UUID, int],
    sizing: Sizing,
    shield_frac: float,
    cur_inflight: int,
    mint: Callable[[], ChunkId],
) -> Assignment | None:
    """Serve ONE free slot for ``job``: pending → draw → speculative re-slice."""
    # (1) Re-dispatch an existing pending row (retry / preempt-resume tail).
    if job.pending:
        agent = _pick_agent(job.allowed_agents, free)
        if agent is None:
            return None
        rng = job.pending.popleft()
        _dec(free, agent)
        return Assignment(
            job_id=job.job_id,
            agent_id=agent,
            chunk_id=mint(),
            range=rng,
            speculative=False,
            parent=None,
        )
    # `single` opt-out: at most one in-flight chunk for the job.
    if job.fanout == FanoutMode.SINGLE and cur_inflight >= 1:
        return None
    # Bound fan-out to slots an eligible agent can actually take now.
    if _eligible_free(job.allowed_agents, free) == 0:
        return None
    # (2) Reservoir draw (fan-out / steady state / widening — one path).
    if job.reservoir.has_reservoir():
        agent = _pick_agent(job.allowed_agents, free)
        if agent is None:
            return None
        chunk = job.reservoir.draw(
            mint(), job.rate, sizing.target_secs, sizing.min_len, sizing.max_len
        )
        if chunk is not None:
            _dec(free, agent)
            return Assignment(
                job_id=job.job_id,
                agent_id=agent,
                chunk_id=chunk.id,
                range=chunk.range,
                speculative=False,
                parent=None,
            )
    # (3) Reservoir dry → speculative tail re-slice (D2), under the guards.
    if job.reslice_ready:
        spec = job.reservoir.plan_speculative(
            mint(), job.rate, sizing.target_secs, sizing.min_len, sizing.max_len, shield_frac
        )
        if spec is not None:
            agent = _pick_agent(job.allowed_agents, free)
            if agent is None:
                return None
            _dec(free, agent)
            job.reservoir.insert_speculative(spec)
            return Assignment(
                job_id=job.job_id,
                agent_id=agent,
                chunk_id=spec.id,
                range=spec.range,
                speculative=True,
                parent=spec.parent,
            )
    return None


def plan_fill_pass(
    jobs: list[JobSlot],
    free_slots: dict[UUID, int],
    quotas: dict[str, Quota],
    sizing: Sizing,
    shield_frac: float,
    capacity: int,
    mint: Callable[[], ChunkId],
) -> list[Assignment]:
    """Plan ONE ``fill_fleet`` pass. Fairness (``select_job``) is in the loop exactly
    as the IO shell runs it; the result is the ordered placements to persist.

    Guarantees (build-plan §4 fan-out-width-vs-fairness property): total placements
    ≤ ``capacity - Σ in_flight_seed``; a job's placements ≤ its eligible free slots
    AND ≤ what repeated ``select_job`` grants; no agent slot assigned twice;
    ``SINGLE`` caps a job at one in-flight chunk, ``SPREAD`` fans out; intra-job
    in-flight overlap only within a parent↔speculative pair.
    """
    free = dict(free_slots)
    assigns: list[Assignment] = []
    if_job: dict[UUID, int] = {j.job_id: j.in_flight_seed for j in jobs}
    group_of: dict[UUID, str] = {j.job_id: j.group for j in jobs}
    total_seed = sum(j.in_flight_seed for j in jobs)
    by_id = {j.job_id: j for j in jobs}
    blocked: set[UUID] = set()

    while True:
        # Capacity ceiling (mirrors `inflight.len() >= want`).
        if total_seed + len(assigns) >= capacity:
            break
        # Group in-flight from the live per-job counts.
        if_group: dict[str, int] = {}
        for jid, n in if_job.items():
            g = group_of.get(jid, "")
            if_group[g] = if_group.get(g, 0) + n
        # Candidates: non-blocked running jobs that still have work.
        cands = [
            Candidate(
                job_id=j.job_id,
                group=j.group,
                priority=j.priority,
                created_at=j.created_at,
                in_flight_job=if_job.get(j.job_id, 0),
            )
            for j in jobs
            if j.job_id not in blocked and _job_has_work(j)
        ]
        if not cands:
            break
        # Fair-share picks WHOSE slot this is — never bypassed.
        job_id = select_job(cands, if_group, quotas)
        if job_id is None:
            break  # every eligible group is at its ceiling
        cur = if_job.get(job_id, 0)
        assignment = _serve_one(by_id[job_id], free, sizing, shield_frac, cur, mint)
        if assignment is not None:
            if_job[job_id] = if_job.get(job_id, 0) + 1
            assigns.append(assignment)
        else:
            blocked.add(job_id)
    return assigns


def reservoir_from_rows(rows: list[TaskRow], total_keyspace: int) -> Reservoir:
    """Rebuild a job's :class:`Reservoir` from its ``tasks`` rows (clock/IO-free):
    ``dispatch_hw = max(offset+len)`` over non-speculative len>0 rows; ``exhausted``
    = union of ``done`` ranges; ``in_flight`` = ``running`` rows with
    ``progress_offset = offset + floor(len*progress)``."""
    keyspace = max(total_keyspace, 0)
    r = Reservoir.new(keyspace)
    hw_candidates = [
        max(t.offset + t.length, 0) for t in rows if not t.speculative and t.length > 0
    ]
    r.dispatch_hw = min(max(hw_candidates, default=0), keyspace)
    for t in rows:
        if t.length <= 0:
            continue
        start = max(t.offset, 0)
        end = max(t.offset + t.length, 0)
        if t.state == "done":
            r.mark_exhausted(KeyRange.new(start, end))
        elif t.state == "running":
            consumed = int(t.length * min(max(t.progress, 0.0), 1.0))
            prog_off = max(t.offset + consumed, 0)
            r.in_flight.append(
                InFlight(
                    id=t.id,
                    range=KeyRange.new(start, end),
                    progress_offset=min(max(prog_off, start), end),
                    speculative=t.speculative,
                    parent=t.parent_task_id,
                )
            )
    return r


def pick_rate(observed_max: int | None, cold_rate: int) -> int:
    """Cold-rate sizing fallback: the observed per-job EMA max if positive, else the
    conservative cold default (≥1 so a draw always makes progress)."""
    if observed_max is not None and observed_max > 0:
        return observed_max
    return max(cold_rate, 1)
