"""The reservoir scheduler model (flamejob v2.7.0, Phase 2 — the behavioral core).

Pure port of ``crates/flamejob-server/src/reservoir.rs``. Like
:mod:`flamejob_server.fairness` and :mod:`flamejob_server.preempt`, this module is
**pure, clock-free, and does no IO**: it decides *what keyspace a chunk should
cover*, and the caller (the scheduler) persists the decision. Every function is
unit-testable in isolation (no GPU, no Postgres).

The model (build plan §1.1): per job, the remaining keyspace ``[0, K)``
(K = hashcat ``--keyspace`` for the attack) is tracked as three
disjoint-by-construction regions:

- **Reservoir** = ``[dispatch_hw, K)`` — never dispatched. ``dispatch_hw`` is a
  single monotonically-increasing job-level cursor.
- **In-flight** = the running chunks, each a :class:`KeyRange` with a live
  ``progress_offset`` (updated from agent telemetry, the #36 EMA/offset).
- **Exhausted** = a :class:`CoverageSet` ledger of ranges proven searched.

Invariants:

- **I1 (no skip):** ``Reservoir + {in-flight ranges} + Exhausted == [0, K)`` at
  all times (checked by :meth:`Reservoir.covers_keyspace`). A cracking tool may
  *duplicate* work but must never *skip* it.
- **I2 (carve-ahead only):** every speculative chunk covers only indices strictly
  greater than its parent's ``progress_offset`` (:meth:`Reservoir.carve_ahead_ok`).
- **I3 (atomic mutation):** each mutation maps to one Postgres transaction at the
  call site; this module only computes the post-state.

Rust uses ``u64`` here (half-open ranges, overflow-safe arithmetic). Python ints
are unbounded, so the overflow-safety is moot, but the ``ceil_div`` spelling and
the saturating/clamping semantics are preserved verbatim for behavioural fidelity
with the Rust source (and the shared interface contract).

**Mirror status:** this is the pure Phase-2 core the v2.7.0 build plan (§6) asks
the port to mirror. The scheduler wiring that *drives* this module (the reservoir
draw replacing ``plan_chunks`` in ``_fill_fleet``, plus the ``FanoutMode`` /
``tasks.started_at`` plumbing) is deferred until the port's scheduler reaches
reservoir parity — see the PR description's gap report.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from uuid import UUID

# The repo's task id type. A chunk is a ``tasks`` row, keyed by ``uuid`` (see
# ``flamejob_api.agent.AgentTask.task_id`` and the ``tasks.id`` column). Opaque to
# this module — only equality is used.
ChunkId = UUID

# A sensible absolute floor on a speculative carve: never carve a zero-width tail
# even if the caller passes ``min_len == 0``. The real floor is the ``t_pmin_len``
# passed as ``min_len``; this just guarantees a non-empty chunk.
_SPECULATIVE_MIN_FLOOR = 1


def ceil_div(a: int, b: int) -> int:
    """Overflow-safe ceil of ``a / b``; returns ``0`` when ``b == 0`` or ``a == 0``.

    Written ``(a - 1) // b + 1`` (not ``(a + b - 1) // b``) to mirror the Rust
    overflow-safe spelling; equivalent for ``b > 0``.
    """
    if b == 0 or a == 0:
        return 0
    return (a - 1) // b + 1


def chunk_len(rate_per_sec: int, target_secs: int, min_len: int, max_len: int) -> int:
    """Target-duration chunk sizing: ``clamp(rate_per_sec * target_secs, min, max)``.

    Clamps with ``min()``/``max()`` (not a clamp that assumes ``min <= max``) so a
    misconfigured ``min_len > max_len`` yields ``min_len`` rather than raising.
    """
    return max(min(rate_per_sec * target_secs, max_len), min_len)


@dataclass(frozen=True)
class KeyRange:
    """A half-open keyspace range ``[start, end)`` with the invariant ``start <= end``."""

    start: int
    end: int

    @staticmethod
    def new(start: int, end: int) -> KeyRange:
        """Construct a range upholding ``start <= end``: an inverted ``end < start``
        is clamped up to ``start`` (an empty range at ``start``)."""
        return KeyRange(start=start, end=max(end, start))

    def length(self) -> int:
        """Width of the range (saturating; an inverted range yields ``0``)."""
        return max(self.end - self.start, 0)

    def is_empty(self) -> bool:
        return self.start >= self.end

    def contains(self, idx: int) -> bool:
        return self.start <= idx < self.end

    def intersect(self, other: KeyRange) -> KeyRange | None:
        """The overlap of two ranges, or ``None`` if disjoint (or either empty)."""
        start = max(self.start, other.start)
        end = min(self.end, other.end)
        return KeyRange(start=start, end=end) if start < end else None


@dataclass
class InFlight:
    """One running chunk: a ``tasks`` row in state ``running``.

    Invariant ``range.start <= progress_offset <= range.end``. ``speculative`` /
    ``parent`` mirror the ``tasks.speculative`` / ``tasks.parent_task_id`` columns
    (migration 0015): a speculative chunk is a tail carved off ``parent`` by
    :meth:`Reservoir.plan_speculative`.
    """

    id: ChunkId
    range: KeyRange
    progress_offset: int
    speculative: bool = False
    parent: ChunkId | None = None


@dataclass
class CoverageSet:
    """A sorted, disjoint, gap-merged set of :class:`KeyRange` — the exhausted ledger.

    ``add`` merges touching/overlapping ranges and is idempotent (re-adding a
    covered range is a no-op), so the scheduler can UPSERT every reported sub-range
    (common under speculative overlap) and have it collapse harmlessly.
    """

    ranges: list[KeyRange] = field(default_factory=list)

    def add(self, r: KeyRange) -> None:
        """Add a range, merging any existing ranges it overlaps or touches."""
        if r.is_empty():
            return
        lo = r.start
        hi = r.end
        merged: list[KeyRange] = []
        inserted = False
        for existing in self.ranges:
            if existing.end < lo or existing.start > hi:
                # Disjoint and non-adjacent: keep it, preserving sort order.
                if existing.start > hi and not inserted:
                    merged.append(KeyRange(start=lo, end=hi))
                    inserted = True
                merged.append(existing)
            else:
                # Overlaps or touches — absorb into the growing merged range.
                lo = min(lo, existing.start)
                hi = max(hi, existing.end)
        if not inserted:
            merged.append(KeyRange(start=lo, end=hi))
        self.ranges = merged

    def contains_range(self, r: KeyRange) -> bool:
        """Whether ``[r.start, r.end)`` is fully covered (empty query is trivial)."""
        if r.is_empty():
            return True
        return any(e.start <= r.start and r.end <= e.end for e in self.ranges)

    def covered_len(self) -> int:
        return sum(e.length() for e in self.ranges)

    def gaps_within(self, query: KeyRange) -> list[KeyRange]:
        """The sub-ranges of ``query`` not covered, in order."""
        gaps: list[KeyRange] = []
        if query.is_empty():
            return gaps
        cursor = query.start
        for e in self.ranges:
            if e.end <= cursor:
                continue
            if e.start >= query.end:
                break
            if e.start > cursor:
                gaps.append(KeyRange(start=cursor, end=min(e.start, query.end)))
            cursor = max(cursor, e.end)
            if cursor >= query.end:
                break
        if cursor < query.end:
            gaps.append(KeyRange(start=cursor, end=query.end))
        return gaps

    def is_full(self, k: int) -> bool:
        """Whether the set covers the whole keyspace ``[0, k)`` (``k == 0`` is full)."""
        return self.contains_range(KeyRange(start=0, end=k))


@dataclass
class Reservoir:
    """Per-job scheduler state over the keyspace ``[0, keyspace)``.

    Pure and clock-free: each method computes a decision or a post-state; the
    scheduler persists it (one Postgres txn per mutation, I3). Never raises on
    empty/zero inputs.
    """

    keyspace: int
    dispatch_hw: int = 0
    in_flight: list[InFlight] = field(default_factory=list)
    exhausted: CoverageSet = field(default_factory=CoverageSet)

    @staticmethod
    def new(keyspace: int) -> Reservoir:
        return Reservoir(keyspace=keyspace)

    def reservoir_len(self) -> int:
        """Undispatched keyspace width ``keyspace - dispatch_hw`` (saturating)."""
        return max(self.keyspace - self.dispatch_hw, 0)

    def has_reservoir(self) -> bool:
        return self.reservoir_len() > 0

    def remaining_chunks(self, chunk_len_val: int) -> int:
        """How many chunks of width ``chunk_len_val`` the remaining reservoir needs —
        the job-scoped widen/burst demand signal (``ceil(remaining / chunk_len)``)."""
        return ceil_div(self.reservoir_len(), chunk_len_val)

    def draw(
        self,
        chunk_id: ChunkId,
        rate_per_sec: int,
        target_secs: int,
        min_len: int,
        max_len: int,
    ) -> InFlight | None:
        """Draw one target-duration chunk from the head of the reservoir.

        Returns ``None`` when the reservoir is empty. Otherwise the width is
        ``min(chunk_len(...), reservoir_len)`` (never over-draw the tail), the range
        is ``[dispatch_hw, dispatch_hw + len)``, ``dispatch_hw`` advances by ``len``
        (monotonic — the reservoir path never overlaps), and the resulting
        non-speculative :class:`InFlight` is recorded and returned.
        """
        avail = self.reservoir_len()
        if avail == 0:
            return None
        length = min(chunk_len(rate_per_sec, target_secs, min_len, max_len), avail)
        start = self.dispatch_hw
        rng = KeyRange.new(start, start + length)
        self.dispatch_hw = start + length
        chunk = InFlight(
            id=chunk_id, range=rng, progress_offset=start, speculative=False, parent=None
        )
        self.in_flight.append(chunk)
        return chunk

    def update_progress(self, chunk_id: ChunkId, progress_offset: int) -> None:
        """Record a durable progress report: monotonic non-decreasing, clamped into
        the chunk's range. Unknown ``chunk_id`` is ignored."""
        for c in self.in_flight:
            if c.id == chunk_id:
                clamped = min(max(progress_offset, c.range.start), c.range.end)
                c.progress_offset = max(c.progress_offset, clamped)
                return

    def mark_exhausted(self, r: KeyRange) -> None:
        """Fold a proven-searched range into the exhausted ledger (idempotent)."""
        self.exhausted.add(r)

    def complete(self, chunk_id: ChunkId) -> None:
        """Retire a chunk that finished its whole range: mark ``[start, end)``
        exhausted, then remove it. Unknown ``chunk_id`` is a no-op."""
        for i, c in enumerate(self.in_flight):
            if c.id == chunk_id:
                self.exhausted.add(c.range)
                del self.in_flight[i]
                return

    def cancel(self, chunk_id: ChunkId) -> None:
        """Retire a chunk cancelled mid-run: mark only the proven-searched head
        ``[start, progress_offset)`` exhausted — not the unsearched tail, which stays
        uncovered for re-dispatch (preserving I1) — then remove it."""
        for i, c in enumerate(self.in_flight):
            if c.id == chunk_id:
                self.exhausted.add(KeyRange.new(c.range.start, c.progress_offset))
                del self.in_flight[i]
                return

    def plan_speculative(
        self,
        new_id: ChunkId,
        rate_per_sec: int,
        target_secs: int,
        min_len: int,
        max_len: int,
        shield_frac: float,
    ) -> InFlight | None:
        """Plan a speculative tail re-slice (D2) for an idle eligible agent.

        Only valid when the reservoir is empty (a plain :meth:`draw` is strictly
        better otherwise). Picks the running non-speculative chunk with the greatest
        remaining work; bails past ``shield_frac`` searched; carves
        ``len = min(chunk_len(...), remaining - 1)`` so the carve point ``M = end -
        len`` is strictly greater than the parent's ``progress_offset`` (I2); bails
        if the tail would fall below the ``min_len`` floor. Returns the speculative
        :class:`InFlight` ``[M, end)`` (not yet inserted — the caller dispatches then
        calls :meth:`insert_speculative`).
        """
        if self.has_reservoir():
            return None
        if self.searched_fraction() >= shield_frac:
            return None
        parents = [c for c in self.in_flight if not c.speculative]
        if not parents:
            return None
        parent = max(parents, key=lambda c: max(c.range.end - c.progress_offset, 0))
        remaining = max(parent.range.end - parent.progress_offset, 0)
        if remaining < 2:
            return None
        desired = chunk_len(rate_per_sec, target_secs, min_len, max_len)
        length = min(desired, remaining - 1)
        if length < min_len or length < _SPECULATIVE_MIN_FLOOR:
            return None
        m = parent.range.end - length
        return InFlight(
            id=new_id,
            range=KeyRange.new(m, parent.range.end),
            progress_offset=m,
            speculative=True,
            parent=parent.id,
        )

    def insert_speculative(self, spec: InFlight) -> None:
        """Record a planned speculative chunk as in-flight (after dispatch)."""
        self.in_flight.append(spec)

    def is_complete(self) -> bool:
        """Whether the whole keyspace has been searched: ``Exhausted == [0, K)``."""
        return self.exhausted.is_full(self.keyspace)

    def searched_fraction(self) -> float:
        """Fraction of the keyspace proven searched; guards ``keyspace == 0``."""
        if self.keyspace == 0:
            return 1.0 if self.is_complete() else 0.0
        return self.exhausted.covered_len() / self.keyspace

    def covers_keyspace(self) -> bool:
        """Invariant I1 (no skip): whether
        ``union(reservoir, all in-flight ranges, Exhausted) == [0, K)``."""
        cov = CoverageSet(ranges=list(self.exhausted.ranges))
        cov.add(KeyRange.new(self.dispatch_hw, self.keyspace))
        for c in self.in_flight:
            cov.add(c.range)
        return cov.is_full(self.keyspace)

    def carve_ahead_ok(self) -> bool:
        """Invariant I2: whether every speculative chunk begins strictly ahead of its
        (still-live) parent's ``progress_offset``. A spec chunk whose parent retired is
        trivially ok."""
        by_id = {c.id: c for c in self.in_flight}
        for spec in self.in_flight:
            if spec.speculative and spec.parent is not None:
                parent = by_id.get(spec.parent)
                if parent is not None and spec.range.start <= parent.progress_offset:
                    return False
        return True
