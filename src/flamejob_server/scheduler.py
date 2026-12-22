"""The scheduler: admit jobs, hand their keyspace out in chunks, drive each chunk to an
end state, and finish the job. Port of ``scheduler.rs`` (v2.7.3).

On the agent fleet a job's keyspace ``[0, K)`` is a *reservoir*: each pass draws a
target-duration chunk onto every free eligible slot (fair-share decides whose turn it
is), and when the reservoir is dry an idle agent may re-search the tail of a straggler.
On a single box the keyspace is pre-split and a pending chunk fills each free slot.

Four behaviours deliberately differ from Rust v2.7.3, where each was reproduced as a
defect (see ``docs/parity-v2.7.3.md``):

- a job is finished only once its whole keyspace has been handed out;
- a straggler is cancelled only after it reaches the point its helper started from, and
  a cancelled loser is not treated as a failed chunk;
- a stopped chunk keeps the point it was searched up to, so preemption resumes there;
- an attack hashcat cannot split (``--increment``) runs as a single chunk.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import math
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import asyncpg

from flamejob_api.schemas import (
    Event,
    FanoutMode,
    HashCracked,
    JobConfig,
    JobUpdated,
    TaskUpdated,
)
from flamejob_core import JobState, StatusSink, TaskState, order_positionals, redact_error
from flamejob_runner import LocalRunner

from . import fairness, preempt
from .backends import Backend, FleetBackend, JobInputs, LocalBackend, SizingUnavailable
from .cloud import plan as cloud_plan
from .config import Config
from .crypto import Cipher
from .events import EventBus
from .fill_plan import (
    Assignment,
    JobSlot,
    Sizing,
    TaskRow,
    pick_rate,
    plan_fill_pass,
    reservoir_from_rows,
)
from .hcargs import runs_whole
from .hub import AgentHub
from .ingest import store_plains
from .metrics import Metrics
from .preempt import MIN_RUN_SECS, SHIELD_FRAC
from .rerun_prefill import ATTACK_INPUTS, exclude_agents
from .reservoir import KeyRange, Reservoir, ceil_div, chunk_len

# EMA weight for a fresh rate sample (vs. the retained smoothed rate).
ETA_EMA_ALPHA = 0.4
# Minimum elapsed time between rate samples; shorter gaps are too noisy.
ETA_MIN_DT_SECS = 0.75
# A gap longer than this (seconds) is a discontinuity (pause/resume, restart).
ETA_RESET_SECS = 20
# Unanswered or empty keyspace probes before a job is failed.
MAX_SIZING_FAILURES = 3
_TICK_SECS = 2.0

_log = logging.getLogger("flamejob.scheduler")


def plan_chunks(total: int, chunk_size: int, max_chunks: int) -> list[tuple[int, int]]:
    """Split ``total`` keyspace into (offset, len) chunks.

    ``total <= 0`` (unknown) yields a single full-run chunk (len 0 → no
    ``--skip``/``--limit``). The ``max_chunks`` cap widens the chunk size.
    """
    if total <= 0 or chunk_size <= 0:
        return [(0, 0)]
    size = chunk_size
    count = (total + size - 1) // size
    if count > max_chunks:
        size = (total + max_chunks - 1) // max_chunks
    chunks: list[tuple[int, int]] = []
    off = 0
    while off < total:
        length = min(size, total - off)
        chunks.append((off, length))
        off += length
    return chunks


def project_eta(
    prev_progress: float, prev_rate: float, overall: float, dt_secs: float
) -> tuple[float, float | None]:
    """Update the smoothed completion rate from a new progress observation.

    Returns (new_rate, remaining_secs); ``rate`` is progress fraction per second.
    A sub-threshold ``dt_secs`` retains the previous rate. Pure.
    """
    rate = prev_rate
    if dt_secs >= ETA_MIN_DT_SECS:
        inst = (overall - prev_progress) / dt_secs
        if inst > 0.0:
            if prev_rate > 0.0:
                rate = ETA_EMA_ALPHA * inst + (1.0 - ETA_EMA_ALPHA) * prev_rate
            else:
                rate = inst
    remaining: float | None = None
    if rate > 0.0 and overall < 1.0:
        r = (1.0 - overall) / rate
        if math.isfinite(r):
            remaining = r
    return rate, remaining


def chunk_failure_message(attempts: int, reason: str) -> str:
    """The job error when a chunk fails on every attempt. Keeps the old leading phrase
    so existing searches and alerts still match."""
    plural = "" if attempts == 1 else "s"
    return f"chunk failed after retries ({attempts} attempt{plural}); last error: {reason}"


def should_requeue(waiting: bool, failures_so_far: int) -> bool:
    """Whether a job that could not be sized goes back in the queue (else it fails)."""
    return waiting or failures_so_far < MAX_SIZING_FAILURES


@dataclass
class _EtaState:
    progress: float
    at: datetime
    rate: float


class Scheduler:
    """Exactly one per database. asyncio is single-threaded, so the Rust server's
    mutex-guarded maps are plain dicts: a mutation between awaits is atomic."""

    def __init__(
        self,
        pool: asyncpg.Pool,
        cfg: Config,
        hub: AgentHub,
        cipher: Cipher,
        *,
        events: EventBus | None = None,
        metrics: Metrics | None = None,
        burst_demand: dict[UUID, int] | None = None,
        backend: Backend | None = None,
    ) -> None:
        self._pool = pool
        self._cfg = cfg
        self._hub = hub
        self._cipher = cipher
        self._data_dir = Path(cfg.hashcat.data_dir).absolute()
        self._events = events or EventBus()
        self._metrics = metrics
        # agent pool id -> extra cloud instances wanted; read by the cloud autoscaler.
        self._burst_demand = burst_demand if burst_demand is not None else {}
        sc = cfg.scheduler
        self._backend: Backend = backend or (
            FleetBackend(hub)
            if sc.runner == "remote"
            else LocalBackend(
                LocalRunner(
                    cfg.hashcat.binary,
                    cfg.hashcat.workload,
                    cfg.hashcat.data_dir,
                    sc.local_parallelism,
                )
            )
        )
        self._max_retries = 2
        min_len = max(sc.chunk_min_len, 1)
        self._sizing = Sizing(
            target_secs=max(sc.target_secs, 1),
            min_len=min_len,
            max_len=max(sc.chunk_max_len, min_len),
        )

        self._inflight: dict[UUID, UUID] = {}  # task_id -> job_id
        # task_id -> job_id while a finished chunk's outcome is being recorded. Until then
        # its job looks as if it had no work left.
        self._settling: dict[UUID, UUID] = {}
        self._inputs: dict[UUID, JobInputs] = {}  # job_id -> inputs
        self._progress: dict[UUID, tuple[float, int]] = {}  # task_id -> (progress, speed)
        # task_id -> units searched without gaps; absent if the agent doesn't report it.
        self._searched: dict[UUID, int] = {}
        self._eta: dict[UUID, _EtaState] = {}  # job_id -> ETA state
        self._retries: dict[UUID, int] = {}  # task_id -> attempts
        self._sizing_failures: dict[UUID, int] = {}  # job_id -> failed probes
        self._reslice_at: dict[UUID, datetime] = {}  # job_id -> last speculative carve
        self._retired: set[UUID] = set()  # overlap losers whose stream is still closing
        self._consumers: set[asyncio.Task[None]] = set()
        self._run_task: asyncio.Task[None] | None = None
        self._recovered = False

    # ---- lifecycle ----

    def start(self) -> None:
        if self._run_task is None:
            self._run_task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        if self._run_task is not None:
            self._run_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._run_task
            self._run_task = None
        for t in list(self._consumers):
            t.cancel()
        await asyncio.gather(*self._consumers, return_exceptions=True)
        await self._backend.close()

    async def _run(self) -> None:
        while True:
            self._hub.wake.clear()
            try:
                await self.tick()
            except Exception:
                _log.warning("scheduler tick failed", exc_info=True)
            # Wake on the next free-slot or submit event; the timeout is a backstop.
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self._hub.wake.wait(), _TICK_SECS)

    async def tick(self) -> None:
        if not self._recovered:
            await self._recover()
            self._recovered = True
        for job_id in self._inflight_jobs():
            if await self._job_state(job_id) in ("cancelled", "paused"):
                await self._cancel_inflight_for(job_id)
        await self._finalize_completed_jobs()
        await self._requeue_orphaned_running()
        await self._resume_preempted_jobs()
        await self._promote_queued_jobs()
        await self._fill_fleet()
        await self._publish_burst_demand()
        await self._refresh_metrics()

    # ---- database shorthands ----

    async def _exec(self, sql: str, *args: object) -> str:
        async with self._pool.acquire() as conn:
            return str(await conn.execute(sql, *args))

    async def _rows(self, sql: str, *args: object) -> list[asyncpg.Record]:
        async with self._pool.acquire() as conn:
            return list(await conn.fetch(sql, *args))

    async def _val(self, sql: str, *args: object) -> Any:
        async with self._pool.acquire() as conn:
            return await conn.fetchval(sql, *args)

    def _publish(self, event: Event) -> None:
        self._events.publish(event)

    # ---- restart recovery + preemption handoff ----

    async def _recover(self) -> None:
        """Settle what the previous leader left half done; nothing is in flight yet."""
        await self._exec("UPDATE jobs SET state = 'queued' WHERE state = 'assigned'")
        # Chunks that were being stopped. How far they got is unknown, so nothing is
        # skipped. Left as 'running', a preempted job would wait for them forever.
        await self._exec(
            "UPDATE tasks t SET state = 'paused', progress = 0, updated_at = now() "
            "FROM jobs j WHERE j.id = t.job_id AND j.state = 'paused' AND t.state = 'running'"
        )

    async def _requeue_orphaned_running(self) -> None:
        """Re-queue running jobs whose in-memory inputs are gone (a restart mid-job)."""
        for r in await self._rows(
            "SELECT j.id FROM jobs j WHERE j.state = 'running' "
            "AND EXISTS (SELECT 1 FROM tasks t WHERE t.job_id = j.id "
            "AND t.state IN ('pending','running'))"
        ):
            if r["id"] not in self._inputs:
                await self._exec("UPDATE jobs SET state = 'queued' WHERE id = $1", r["id"])

    async def _resume_preempted_jobs(self) -> None:
        """Resume preempt-requeued jobs that have fully stopped: split each stopped chunk
        at its last progress and re-dispatch the remainder, possibly to a new pool. The
        chunks are not re-planned, which would wipe the split."""
        rows = await self._rows(
            "SELECT j.id, j.hashlist_id, j.attack_mode, j.config FROM jobs j "
            "WHERE j.preempt_state = 'requeued' AND j.state = 'paused' "
            "AND (j.resume_after IS NULL OR j.resume_after <= now()) "
            "AND NOT EXISTS (SELECT 1 FROM tasks t WHERE t.job_id = j.id "
            "AND t.state = 'running')"
        )
        for row in rows:
            job_id = row["id"]
            if self._unsettled(job_id):
                continue  # still stopping, or recording how far it got; wait a tick
            try:
                # Before the split: a job that can't be sized yet stays untouched.
                inputs = await self._prepare_inputs(
                    job_id, row["hashlist_id"], row["attack_mode"], row["config"]
                )
            except SizingUnavailable as exc:
                _log.debug("preempt-resume %s: %s", job_id, exc)
                continue
            except Exception:
                _log.exception("preempt-resume %s: failed to rebuild inputs", job_id)
                continue
            async with self._pool.acquire() as conn, conn.transaction():
                tasks = await conn.fetch(
                    "SELECT id, keyspace_offset, keyspace_len, progress FROM tasks "
                    "WHERE job_id = $1 AND state = 'paused'",
                    job_id,
                )
                for t in tasks:
                    off, length = t["keyspace_offset"], t["keyspace_len"]
                    noff, nlen = preempt.remaining_window(off, length, t["progress"])
                    if length > 0 and nlen <= 0:
                        await conn.execute(
                            "UPDATE tasks SET state = 'done', progress = 1, updated_at = now() "
                            "WHERE id = $1",
                            t["id"],
                        )
                    else:
                        await conn.execute(
                            "UPDATE tasks SET keyspace_offset = $2, keyspace_len = $3, "
                            "state = 'pending', progress = 0 WHERE id = $1",
                            t["id"],
                            noff,
                            nlen,
                        )
                await conn.execute(
                    "UPDATE jobs SET state = 'running', preempt_state = NULL, "
                    "est_completion = NULL WHERE id = $1",
                    job_id,
                )
            self._inputs[job_id] = inputs
            self._publish(JobUpdated(job_id=job_id, state=JobState.RUNNING))
            _log.info("preempted job %s resumed", job_id)

    # ---- admission ----

    async def _promote_queued_jobs(self) -> None:
        limit = self._cfg.scheduler.max_concurrent_jobs  # 0 = unlimited
        while True:
            if limit > 0:
                active = await self._val(
                    "SELECT count(*) FROM jobs WHERE state IN ('assigned','running')"
                )
                if active >= limit:
                    break
            if not await self._claim_and_start():
                break

    async def _claim_and_start(self) -> bool:
        # A fleet job is sized by asking a free agent. With none free, leave the queue
        # alone; the next free-slot event wakes the loop.
        if self._backend.remote and not any((await self._hub.free_slots_by_agent()).values()):
            return False
        async with self._pool.acquire() as conn, conn.transaction():
            row = await conn.fetchrow(
                "SELECT id, hashlist_id, attack_mode, config FROM jobs "
                "WHERE state = 'queued' AND NOT id = ANY($1::uuid[]) "
                "ORDER BY COALESCE(priority_override, priority), created_at "
                "FOR UPDATE SKIP LOCKED LIMIT 1",
                # Resumed before its stopped chunks have ended: those would be counted
                # against the new run.
                list({*self._inflight.values(), *self._settling.values()}),
            )
            if row is None:
                return False
            await conn.execute("UPDATE jobs SET state = 'assigned' WHERE id = $1", row["id"])
        job_id = row["id"]
        try:
            await self._launch(job_id, row["hashlist_id"], row["attack_mode"], row["config"])
            return True
        except SizingUnavailable as exc:
            failures = self._sizing_failures.get(job_id, 0) + (0 if exc.waiting else 1)
            self._sizing_failures[job_id] = failures
            if should_requeue(exc.waiting, failures):
                _log.warning("job %s not sized yet (%s); back to the queue", job_id, exc.reason)
                await self._exec(
                    "UPDATE jobs SET state = 'queued' WHERE id = $1 AND state = 'assigned'",
                    job_id,
                )
                self._cleanup(job_id)
                return False  # stop promoting for this pass; retry on the next
            error = str(exc)
        except Exception as exc:
            _log.exception("failed to launch job %s", job_id)
            error = str(exc) or type(exc).__name__
        self._sizing_failures.pop(job_id, None)
        await self._set_job_terminal(job_id, "error", redact_error(error))
        return True

    async def _launch(
        self, job_id: UUID, hashlist_id: UUID, attack_mode: int, config: object
    ) -> None:
        total, cracked = await self._counts(job_id)
        if total > 0 and cracked >= total:
            await self._set_job_terminal(job_id, "completed")  # nothing left to find
            return
        inputs = await self._prepare_inputs(job_id, hashlist_id, attack_mode, config)
        sc = self._cfg.scheduler
        async with self._pool.acquire() as conn, conn.transaction():
            await conn.execute("DELETE FROM tasks WHERE job_id = $1", job_id)
            if not self._backend.remote:
                await conn.executemany(
                    "INSERT INTO tasks "
                    "(id, job_id, runner_id, keyspace_offset, keyspace_len, state) "
                    "VALUES ($1, $2, 'local', $3, $4, 'pending')",
                    [
                        (uuid4(), job_id, off, length)
                        for off, length in plan_chunks(
                            inputs.total_keyspace, sc.chunk_size, max(sc.max_chunks, 1)
                        )
                    ],
                )
            # Only from 'assigned': a cancel that arrived while sizing must win.
            started = await conn.execute(
                "UPDATE jobs SET state = 'running', started_at = now() "
                "WHERE id = $1 AND state = 'assigned'",
                job_id,
            )
        self._sizing_failures.pop(job_id, None)
        if started != "UPDATE 1":
            return
        self._inputs[job_id] = inputs
        self._publish(JobUpdated(job_id=job_id, state=JobState.RUNNING))
        _log.info("job %s admitted, keyspace %d", job_id, inputs.total_keyspace)

    async def _prepare_inputs(
        self, job_id: UUID, hashlist_id: UUID, attack_mode: int, config: object
    ) -> JobInputs:
        data = json.loads(config) if isinstance(config, str) else config
        jc = JobConfig.model_validate(data or {})
        hash_type = await self._val("SELECT hash_type FROM hashlists WHERE id = $1", hashlist_id)
        if hash_type is None:
            raise ValueError("the job's hashlist no longer exists")
        # Solved hashes are left out: they would only slow the run.
        rows = await self._rows(
            "SELECT hash, salt FROM hashes WHERE hashlist_id = $1 AND plain IS NULL",
            hashlist_id,
        )
        hashes = [f"{r['hash']}:{r['salt']}" if r["salt"] else r["hash"] for r in rows]

        async def path_of(kind: str, file_id: UUID) -> str:
            path = await self._val("SELECT path FROM files WHERE id = $1", file_id)
            if path is None:
                raise ValueError(f"{kind} file {file_id} not found")
            return str(path)

        w1, w2, uses_mask = ATTACK_INPUTS.get(attack_mode, (True, False, False))
        wl1 = jc.wordlist_file_id if w1 else None
        wl2 = jc.wordlist_file_id2 if w2 else None
        mask = jc.mask if uses_mask else None
        primary, secondary = order_positionals(
            attack_mode,
            await path_of("wordlist", wl1) if wl1 is not None else None,
            await path_of("wordlist", wl2) if wl2 is not None else None,
            mask,
        )
        if primary is None:
            raise ValueError("job has no primary input (wordlist or mask)")
        if attack_mode in (1, 6, 7) and secondary is None:
            raise ValueError(
                f"attack mode {attack_mode} needs a second input (combinator/hybrid)"
            )
        inputs = JobInputs(
            hash_type=hash_type,
            attack_mode=attack_mode,
            hashes=hashes,
            mask=mask,
            wordlist_id=wl1,
            wordlist2_id=wl2,
            rule_ids=list(jc.rule_file_ids),
            primary=primary,
            secondary=secondary,
            # A deleted rule file fails the job: running without it would report the
            # keyspace as searched when the rules were never applied.
            rule_paths=[await path_of("rule", r) for r in jc.rule_file_ids],
            extra_args=list(jc.extra_args),
        )
        if not self._backend.remote:
            hash_file = self._data_dir / "jobs" / f"{job_id}.hashes"
            await asyncio.to_thread(_write_lines, hash_file, hashes)
            inputs.hash_file = str(hash_file)
        inputs.whole = runs_whole(inputs.extra_args)
        inputs.total_keyspace = 1 if inputs.whole else await self._backend.keyspace(inputs)
        return inputs

    # ---- handing out work ----

    async def _fill_fleet(self) -> None:
        if self._backend.remote:
            await self._fill_reservoir()
        else:
            await self._fill_local()

    def _inflight_by_job(self) -> dict[UUID, int]:
        # A chunk counts until its end is recorded, or a job limited to one chunk at a
        # time would briefly show two.
        counts: dict[UUID, int] = {}
        for job_id in (self._settling | self._inflight).values():
            counts[job_id] = counts.get(job_id, 0) + 1
        return counts

    async def _fill_local(self) -> None:
        want = max(await self._backend.capacity(), 1)
        quotas = await self._load_quotas()
        while len(self._inflight) < want:
            groups = {
                r["id"]: r["g"]
                for r in await self._rows(
                    "SELECT id, COALESCE(owner_group_sid, '') AS g FROM jobs "
                    "WHERE state IN ('running','assigned')"
                )
            }
            if_job = self._inflight_by_job()
            if_group: dict[str, int] = {}
            for job_id, n in if_job.items():
                g = groups.get(job_id, "")
                if_group[g] = if_group.get(g, 0) + n
            cands = [
                fairness.Candidate(
                    job_id=r["id"],
                    group=r["g"],
                    priority=r["prio"],
                    created_at=r["created"],
                    in_flight_job=if_job.get(r["id"], 0),
                )
                for r in await self._rows(
                    "SELECT j.id, COALESCE(j.owner_group_sid, '') AS g, "
                    "COALESCE(j.priority_override, j.priority) AS prio, "
                    "EXTRACT(EPOCH FROM j.created_at)::bigint AS created "
                    "FROM jobs j WHERE j.state = 'running' AND EXISTS "
                    "(SELECT 1 FROM tasks t WHERE t.job_id = j.id AND t.state = 'pending')"
                )
                if r["id"] in self._inputs
            ]
            picked = fairness.select_job(cands, if_group, quotas) if cands else None
            if picked is None:
                break
            chunk = await self._rows(
                "SELECT id, keyspace_offset, keyspace_len FROM tasks "
                "WHERE job_id = $1 AND state = 'pending' ORDER BY keyspace_offset LIMIT 1",
                picked,
            )
            if not chunk:
                break
            c = chunk[0]
            if not await self._start_chunk(
                picked, c["id"], c["keyspace_offset"], c["keyspace_len"]
            ):
                break

    async def _fill_reservoir(self) -> None:
        """One fan-out pass: snapshot, plan (pure), then persist + dispatch each placement."""
        want = max(await self._backend.capacity(), 1)
        free = await self._hub.free_slots_by_agent()
        if not any(free.values()):
            return
        quotas = await self._load_quotas()
        if_job = self._inflight_by_job()
        rows = await self._rows(
            "SELECT j.id, COALESCE(j.owner_group_sid, '') AS g, j.pinned_agent_id, "
            "COALESCE(j.priority_override, j.priority) AS prio, "
            "EXTRACT(EPOCH FROM j.created_at)::bigint AS created, "
            "COALESCE(j.config->>'fanout', 'spread') AS fanout "
            "FROM jobs j WHERE j.state = 'running'"
        )
        slots: list[JobSlot] = []
        for r in rows:
            job_id = r["id"]
            inputs = self._inputs.get(job_id)
            if inputs is None:
                continue
            allowed = await self._eligible_agents_for(job_id)
            pin = r["pinned_agent_id"]
            if pin is not None:
                # Plan against the pin, or a pinned job claims slots it can't use.
                allowed = [pin] if allowed is None or pin in allowed else []
            tasks = await self._task_rows(job_id)
            slots.append(
                JobSlot(
                    job_id=job_id,
                    group=r["g"],
                    priority=r["prio"],
                    created_at=r["created"],
                    fanout=FanoutMode.SINGLE if r["fanout"] == "single" else FanoutMode.SPREAD,
                    allowed_agents=allowed,
                    rate=self._rate_for(job_id),
                    pending=deque(
                        (t.id, KeyRange.new(t.offset, t.offset + t.length))
                        for t in sorted(tasks, key=lambda t: t.offset)
                        if t.state == "pending" and t.length > 0
                    ),
                    reservoir=_plannable(tasks, inputs.total_keyspace),
                    in_flight_seed=if_job.get(job_id, 0),
                    reslice_ready=await self._reslice_ready(job_id),
                )
            )
        for a in plan_fill_pass(slots, free, quotas, self._sizing, SHIELD_FRAC, want, uuid4):
            await self._execute(a)

    async def _task_rows(self, job_id: UUID) -> list[TaskRow]:
        return [
            TaskRow(
                id=r["id"],
                offset=r["keyspace_offset"],
                length=r["keyspace_len"],
                progress=r["progress"],
                state=r["state"],
                speculative=r["speculative"],
                parent_task_id=r["parent_task_id"],
            )
            for r in await self._rows(
                "SELECT id, keyspace_offset, keyspace_len, progress, state::text AS state, "
                "speculative, parent_task_id FROM tasks WHERE job_id = $1",
                job_id,
            )
        ]

    def _rate_for(self, job_id: UUID) -> int:
        speeds = [
            self._progress[t][1]
            for t, j in self._inflight.items()
            if j == job_id and t in self._progress
        ]
        return pick_rate(max(speeds, default=None), self._cfg.scheduler.cold_rate)

    async def _reslice_ready(self, job_id: UUID) -> bool:
        last = self._reslice_at.get(job_id)
        cooldown = max(self._cfg.scheduler.reslice_cooldown_secs, 0)
        if last is not None and (_now() - last).total_seconds() < cooldown:
            return False
        async with self._pool.acquire() as conn:
            return await preempt.overall_progress(conn, job_id) < SHIELD_FRAC

    async def _execute(self, a: Assignment) -> None:
        """Persist one placement, then dispatch it. The INSERT is the durable advance of
        the job's hand-out position, so it must commit before any agent sees the chunk."""
        off, length = a.range.start, a.range.length()
        if a.adopt:
            await self._start_chunk(a.job_id, a.chunk_id, off, length)
            return
        allowed = await self._eligible_agents_for(a.job_id)  # re-derived at dispatch
        async with self._pool.acquire() as conn, conn.transaction():
            if a.speculative:
                ran = await conn.fetchval(
                    "SELECT EXTRACT(EPOCH FROM (now() - started_at))::bigint FROM tasks "
                    "WHERE id = $1 AND state = 'running' AND started_at IS NOT NULL",
                    a.parent,
                )
                if ran is None or ran < MIN_RUN_SECS:
                    return  # too early to help; the next pass tries again
            await conn.execute(
                "INSERT INTO tasks (id, job_id, runner_id, keyspace_offset, keyspace_len, "
                "state, speculative, parent_task_id, started_at) "
                "VALUES ($1, $2, 'remote', $3, $4, 'running', $5, $6, now())",
                a.chunk_id,
                a.job_id,
                off,
                length,
                a.speculative,
                a.parent,
            )
            if a.speculative:
                await conn.execute(
                    "INSERT INTO audit_events "
                    "(actor_user_id, action, target_type, target_id, outcome, detail) "
                    "VALUES (NULL, 'schedule.reslice', 'job', $1, 'ok', $2::jsonb)",
                    str(a.job_id),
                    json.dumps(
                        {
                            "parent_task_id": str(a.parent),
                            "speculative_task_id": str(a.chunk_id),
                            "keyspace_offset": off,
                            "keyspace_len": length,
                            "reason": "reservoir dry; carve idle-agent tail",
                        }
                    ),
                )
        if a.speculative:
            self._reslice_at[a.job_id] = _now()
        await self._dispatch(a.job_id, a.chunk_id, off, length, allowed)

    async def _start_chunk(self, job_id: UUID, task_id: UUID, offset: int, length: int) -> bool:
        """Run an existing pending row."""
        allowed = await self._eligible_agents_for(job_id)
        await self._exec(
            "UPDATE tasks SET state = 'running', started_at = now(), updated_at = now() "
            "WHERE id = $1",
            task_id,
        )
        return await self._dispatch(job_id, task_id, offset, length, allowed)

    async def _dispatch(
        self,
        job_id: UUID,
        task_id: UUID,
        offset: int,
        length: int,
        allowed: list[UUID] | None,
    ) -> bool:
        pinned = await self._val("SELECT pinned_agent_id FROM jobs WHERE id = $1", job_id)
        inputs = self._inputs.get(job_id)
        if inputs is None:
            return False
        sink: StatusSink = asyncio.Queue()
        # Registered before the start: a fast chunk can finish before start() returns.
        self._inflight[task_id] = job_id
        self._progress[task_id] = (0.0, 0)
        try:
            await self._backend.start(task_id, inputs, offset, length, pinned, allowed, sink)
        except Exception as exc:
            _log.error("chunk %s of job %s failed to start: %s", task_id, job_id, exc)
            self._inflight.pop(task_id, None)
            self._progress.pop(task_id, None)
            await self._handle_chunk_failure(
                job_id, task_id, f"the chunk could not be started: start: {exc}"
            )
            return False
        t = asyncio.create_task(self._consume(job_id, task_id, sink))
        self._consumers.add(t)
        t.add_done_callback(self._consumers.discard)
        return True

    # ---- eligibility + quotas ----

    async def _load_quotas(self) -> dict[str, fairness.Quota]:
        return {
            r["group_sid"]: fairness.Quota(
                weight=max(float(r["weight"]), 1.0), floor=r["floor_slots"], ceil=r["ceil_slots"]
            )
            for r in await self._rows(
                "SELECT group_sid, weight, floor_slots, ceil_slots FROM group_quota"
            )
        }

    async def _eligible_agents_for(self, job_id: UUID) -> list[UUID] | None:
        """Agents this job may run on right now; None = any. Derived server-side at every
        dispatch from the owner's granted pools and the hashlist's sensitivity."""
        row = (
            await self._rows(
                "SELECT j.eligible_pool_ids, h.sensitive FROM jobs j "
                "JOIN hashlists h ON h.id = j.hashlist_id WHERE j.id = $1",
                job_id,
            )
        )[0]
        pools = row["eligible_pool_ids"]
        barred = await self._cloud_agents() if row["sensitive"] else []
        if not pools:
            if not barred:
                return None
            agents = await self._rows("SELECT id FROM agents")
        else:
            agents = await self._rows(
                "SELECT DISTINCT agent_id AS id FROM agent_pool_members "
                "WHERE pool_id = ANY($1)",
                pools,
            )
        return exclude_agents([r["id"] for r in agents], barred)

    async def _cloud_agents(self) -> list[UUID]:
        """Agents on rented hardware: members of a cloud-backed pool, or correlated to a
        launched instance. A lookup failure propagates, so a sensitive chunk is never
        dispatched on a guess."""
        rows = await self._rows(
            "SELECT m.agent_id AS id FROM agent_pool_members m "
            "JOIN agent_pools p ON p.id = m.pool_id WHERE p.name = ANY($1::text[]) "
            "UNION SELECT agent_id FROM cloud_instances WHERE agent_id IS NOT NULL",
            [p.agent_pool for p in self._cfg.cloud.pools],
        )
        return [r["id"] for r in rows]

    # ---- following a chunk ----

    async def _consume(self, job_id: UUID, task_id: UUID, sink: StatusSink) -> None:
        last = TaskState.RUNNING
        error: str | None = None
        while (u := await sink.get()) is not None:
            try:
                error = u.error or error
                last = u.state
                if u.searched is not None:
                    self._searched[task_id] = max(u.searched, self._searched.get(task_id, 0))
                if task_id in self._retired or sink.qsize() > 1:
                    continue  # with a slow database, skip to the newest update
                # Progress only moves forward: the closing frame of a stopped chunk
                # carries 0.
                progress = max(u.progress, self._progress.get(task_id, (0.0, 0))[0])
                self._progress[task_id] = (progress, u.speed)
                await self._exec(
                    # Not the state: a chunk ends when _finalize_chunk says so.
                    "UPDATE tasks SET progress = $1, speed = $2, updated_at = now() "
                    "WHERE id = $3",
                    progress,
                    u.speed,
                    task_id,
                )
                if self._backend.remote:
                    await self._settle_overlap(job_id)
                eta = await self._compute_job_eta(job_id) or u.eta
                if eta is not None and eta > _now():
                    await self._exec(
                        "UPDATE jobs SET est_completion = $1 WHERE id = $2", eta, job_id
                    )
                self._publish(
                    TaskUpdated(
                        job_id=job_id,
                        task_id=task_id,
                        progress=progress,
                        speed=u.speed,
                        eta=u.eta,
                    )
                )
            except (asyncpg.PostgresError, OSError):
                # One lost update must not strand the chunk; the final state is retried.
                _log.warning("status update for chunk %s lost", task_id, exc_info=True)
        self._settling[task_id] = job_id
        try:
            while True:
                try:
                    await self._finalize_chunk(job_id, task_id, last, error)
                    break
                except (asyncpg.PostgresError, OSError):
                    _log.warning("finalizing chunk %s failed; retrying", task_id, exc_info=True)
                    await asyncio.sleep(_TICK_SECS)
        finally:
            del self._settling[task_id]
        self._hub.wake.set()

    async def _settle_overlap(self, job_id: UUID) -> None:
        """End duplicated work between a straggler and the helper that took its tail.

        The helper covers ``[m, end)``. Until the straggler reaches ``m`` only it covers
        ``[.., m)``, so neither may be stopped. From there both can finish the tail:
        keep the one that will be done first, and cut the other's row to what it really
        covered."""
        for r in await self._rows(
            "SELECT s.id AS spec, s.keyspace_offset AS m, s.keyspace_len AS slen, "
            "s.progress AS sprog, s.state::text AS sstate, "
            "p.id AS parent, p.keyspace_offset AS poff, p.keyspace_len AS plen, "
            "p.state::text AS pstate "
            "FROM tasks s JOIN tasks p ON p.id = s.parent_task_id "
            "WHERE s.job_id = $1 AND s.speculative "
            "AND s.state IN ('running','done') AND p.state IN ('running','done') "
            "AND s.keyspace_offset + s.keyspace_len = p.keyspace_offset + p.keyspace_len",
            job_id,
        ):
            m, end = r["m"], r["m"] + r["slen"]
            # Known gap-free ground only: cutting the straggler short on its progress
            # figure could leave part of the keyspace unsearched.
            parent_at = r["poff"] + self._searched.get(r["parent"], 0)
            spec_at = m + math.floor(r["slen"] * min(max(r["sprog"], 0.0), 1.0))
            if r["pstate"] == "done":
                await self._retire(r["spec"], spec_at - m)
            elif parent_at < m:
                continue
            elif r["sstate"] == "done":
                await self._retire(r["parent"], m - r["poff"])
            else:
                parent_speed = self._progress.get(r["parent"], (0.0, 0))[1]
                spec_speed = self._progress.get(r["spec"], (0.0, 0))[1]
                if parent_speed <= 0 or spec_speed <= 0:
                    continue  # no basis to choose yet
                if (end - spec_at) / spec_speed < (end - parent_at) / parent_speed:
                    await self._retire(r["parent"], m - r["poff"])
                else:
                    await self._retire(r["spec"], spec_at - m)

    async def _retire(self, task_id: UUID, covered: int) -> None:
        if task_id not in self._inflight:
            return
        self._retired.add(task_id)
        await self._exec(
            "UPDATE tasks SET state = 'done', keyspace_len = $2, progress = 1, speed = 0, "
            "updated_at = now() WHERE id = $1",
            task_id,
            covered,
        )
        await self._backend.cancel(task_id)

    async def _finalize_chunk(
        self, job_id: UUID, task_id: UUID, last: TaskState, error: str | None
    ) -> None:
        self._inflight.pop(task_id, None)
        self._progress.pop(task_id, None)
        searched = self._searched.pop(task_id, 0)
        if task_id in self._retired:
            self._retired.discard(task_id)
            return  # the row already says what it covered; the backstop ends the job
        if not self._backend.remote:
            # Whatever the job's state: a stopped chunk's finds must not be lost.
            await self._import_local_cracked(job_id, task_id)
        st = await self._job_state(job_id)
        if st in ("cancelled", "paused", "completed", "exhausted", "error"):
            if st == "paused":
                end = "done" if last is TaskState.DONE else "paused"
            elif st == "cancelled":
                end = "failed"
            else:
                end = "done" if last is TaskState.DONE else "failed"
            if end == "paused":
                # What a handoff may skip. Unknown (a Rust agent) counts as nothing. One
                # statement: a paused row must never show hashcat's own progress figure,
                # which has gaps.
                await self._exec(
                    "UPDATE tasks SET state = 'paused', updated_at = now(), "
                    "progress = $2::float8 / GREATEST(keyspace_len, 1) WHERE id = $1",
                    task_id,
                    searched,
                )
            else:
                await self._set_task(task_id, end)
            if self._inflight_count_for(job_id) == 0:
                self._inputs.pop(job_id, None)
            return

        total, cracked = await self._counts(job_id)
        if total > 0 and cracked >= total:
            await self._set_task(task_id, "done")
            await self._cancel_inflight_for(job_id)
            await self._set_job_terminal(job_id, "completed")
        elif last is TaskState.DONE:
            await self._set_task(task_id, "done")
            if self._backend.remote:
                await self._settle_overlap(job_id)
            pending = await self._val(
                "SELECT count(*) FROM tasks WHERE job_id = $1 AND state = 'pending'", job_id
            )
            if (
                pending == 0
                and not self._unsettled(job_id, besides=task_id)
                and not await self._has_undrawn(job_id)
            ):
                await self._finish(job_id)
        else:
            await self._handle_chunk_failure(job_id, task_id, error)

    async def _handle_chunk_failure(
        self, job_id: UUID, task_id: UUID, error: str | None
    ) -> None:
        """Retry a failed chunk, or fail the job once its attempts are used up."""
        reason = error or "no reason was reported"
        # A helper re-searches part of a straggler that still covers it: just drop it.
        if (
            await self._exec(
                "UPDATE tasks s SET state = 'failed', last_error = $2, failures = s.failures + 1, "
                "speed = 0, updated_at = now() FROM tasks p "
                "WHERE s.id = $1 AND s.speculative AND p.id = s.parent_task_id "
                "AND p.state IN ('pending','running') AND "
                "s.keyspace_offset + s.keyspace_len = p.keyspace_offset + p.keyspace_len",
                task_id,
                reason,
            )
            == "UPDATE 1"
        ):
            return
        attempts = self._retries.get(task_id, 0) + 1
        self._retries[task_id] = attempts
        retry = attempts <= self._max_retries
        await self._exec(
            "UPDATE tasks SET last_error = $2, failures = failures + 1, "
            "last_error_agent = CASE WHEN $3 THEN COALESCE(last_error_agent, 'this server') "
            "ELSE last_error_agent END, "
            "state = CASE WHEN $4 THEN 'pending' ELSE 'failed' END::task_state, "
            "progress = CASE WHEN $4 THEN 0 ELSE progress END, speed = 0, updated_at = now() "
            "WHERE id = $1",
            task_id,
            reason,
            not self._backend.remote,
            retry,
        )
        if retry:
            _log.warning("chunk %s failed (attempt %d), retrying: %s", task_id, attempts, reason)
            return
        self._retries.pop(task_id, None)
        await self._cancel_inflight_for(job_id)
        await self._set_job_terminal(job_id, "error", chunk_failure_message(attempts, reason))

    async def _compute_job_eta(self, job_id: UUID) -> datetime | None:
        rows = await self._rows(
            "SELECT id, state::text AS st, keyspace_len FROM tasks WHERE job_id = $1", job_id
        )
        total = 0.0
        done = 0.0
        for r in rows:
            length = r["keyspace_len"]
            if length <= 0:
                continue
            fl = float(length)
            total += fl
            if r["st"] == "done":
                done += fl
            else:
                p, _ = self._progress.get(r["id"], (0.0, 0))
                done += fl * min(max(p, 0.0), 1.0)
        if total <= 0.0:
            return None
        overall = min(max(done / total, 0.0), 1.0)
        if overall >= 1.0:
            return None

        now = _now()
        prev = self._eta.get(job_id)
        remaining: float | None
        if prev is not None and (now - prev.at).total_seconds() > ETA_RESET_SECS:
            self._eta[job_id] = _EtaState(progress=overall, at=now, rate=0.0)
            remaining = None
        elif prev is not None:
            dt = (now - prev.at).total_seconds()
            rate, remaining = project_eta(prev.progress, prev.rate, overall, dt)
            if dt >= ETA_MIN_DT_SECS:
                self._eta[job_id] = _EtaState(progress=overall, at=now, rate=rate)
        else:
            self._eta[job_id] = _EtaState(progress=overall, at=now, rate=0.0)
            remaining = None
        if remaining is None or remaining <= 0.0:
            return None
        return now + timedelta(seconds=remaining)

    # ---- finishing a job ----

    async def _has_undrawn(self, job_id: UUID) -> bool:
        """Whether part of a fleet job's keyspace has never been handed out. Without
        this a job whose chunks happen to all be finished looks fully searched."""
        inputs = self._inputs.get(job_id)
        if not self._backend.remote or inputs is None:
            return False
        drawn = await self._val(
            "SELECT COALESCE(max(keyspace_offset + keyspace_len), 0) FROM tasks "
            "WHERE job_id = $1 AND NOT speculative",
            job_id,
        )
        return int(drawn) < inputs.total_keyspace

    async def _finalize_completed_jobs(self) -> None:
        """Backstop: finish running jobs whose chunks have all ended."""
        for r in await self._rows(
            "SELECT j.id FROM jobs j WHERE j.state = 'running' "
            "AND NOT EXISTS (SELECT 1 FROM tasks t WHERE t.job_id = j.id "
            "AND t.state IN ('pending','running'))"
        ):
            job_id = r["id"]
            if self._unsettled(job_id) or await self._has_undrawn(job_id):
                continue
            failed = await self._val(
                "SELECT count(*) FROM tasks WHERE job_id = $1 AND state = 'failed' "
                "AND NOT speculative",
                job_id,
            )
            if failed or (self._backend.remote and job_id not in self._inputs):
                # Restarted between chunks, or while recording a failure: "all drawn
                # chunks ended" proves nothing. Run it again rather than call it searched.
                total, cracked = await self._counts(job_id)
                if not (total > 0 and cracked >= total):
                    await self._exec("UPDATE jobs SET state = 'queued' WHERE id = $1", job_id)
                    continue
            await self._finish(job_id)

    async def _finish(self, job_id: UUID) -> None:
        total, cracked = await self._counts(job_id)
        done = total > 0 and cracked >= total
        await self._set_job_terminal(job_id, "completed" if done else "exhausted")

    async def _set_job_terminal(self, job_id: UUID, state: str, error: str | None = None) -> None:
        # Only the first transition out of a live state wins.
        res = await self._exec(
            "UPDATE jobs SET state = $2::job_state, error = $3, finished_at = now(), "
            "est_completion = NULL WHERE id = $1 "
            "AND state NOT IN ('completed','exhausted','cancelled','error')",
            job_id,
            state,
            error,
        )
        if res == "UPDATE 1":
            self._publish(JobUpdated(job_id=job_id, state=JobState(state)))
            _log.info("job %s finished: %s", job_id, state)
        self._cleanup(job_id)

    def _cleanup(self, job_id: UUID) -> None:
        for tid in [t for t, j in self._inflight.items() if j == job_id]:
            self._inflight.pop(tid, None)
        inputs = self._inputs.pop(job_id, None)
        if inputs is not None and inputs.hash_file:
            with contextlib.suppress(OSError):
                Path(inputs.hash_file).unlink()
        self._eta.pop(job_id, None)
        self._reslice_at.pop(job_id, None)

    async def _import_local_cracked(self, job_id: UUID, task_id: UUID) -> None:
        outfile = LocalRunner.outfile_path(self._cfg.hashcat.data_dir, task_id)
        try:
            text = await asyncio.to_thread(outfile.read_text, "utf-8", "replace")
        except OSError:
            return  # hashcat creates it on the first crack
        found = [line.strip().rpartition(":") for line in text.split("\n")]
        pairs = [(h, p) for h, sep, p in found if sep]
        hashlist_id = await self._val("SELECT hashlist_id FROM jobs WHERE id = $1", job_id)
        if hashlist_id is None:
            return
        for h in await store_plains(self._pool, self._cipher, hashlist_id, pairs):
            self._publish(HashCracked(hashlist_id=hashlist_id, hash=h))
        with contextlib.suppress(OSError):
            await asyncio.to_thread(outfile.unlink)  # plaintext; now stored encrypted

    # ---- cloud burst demand + metrics ----

    async def _publish_burst_demand(self) -> None:
        """Extra cloud instances each pool's bursting jobs want, after every cap. The
        autoscaler folds this into its plan; it never affects who gets a slot."""
        self._burst_demand.clear()
        if not self._cfg.cloud.pools:
            return
        ids = {
            r["name"]: r["id"]
            for r in await self._rows(
                "SELECT id, name FROM agent_pools WHERE name = ANY($1::text[])",
                [p.agent_pool for p in self._cfg.cloud.pools],
            )
        }
        by_pool = {
            ids[p.agent_pool]: p for p in self._cfg.cloud.pools if p.agent_pool in ids
        }
        if not by_pool:
            return
        for r in await self._rows(
            "SELECT j.id, j.config, h.sensitive FROM jobs j "
            "JOIN hashlists h ON h.id = j.hashlist_id "
            "WHERE j.state = 'running' AND jsonb_typeof(j.config->'burst') = 'object'"
        ):
            burst = JobConfig.model_validate_json(r["config"]).burst
            inputs = self._inputs.get(r["id"])
            pool = by_pool.get(burst.pool_id) if burst is not None else None
            if burst is None or pool is None or inputs is None:
                continue
            tasks = await self._task_rows(r["id"])
            reservoir = reservoir_from_rows(tasks, inputs.total_keyspace)
            if reservoir.searched_fraction() >= SHIELD_FRAC:
                continue  # nearly done: the burst ends
            per_instance = max(pool.gpus_per_instance, 1)
            s = self._sizing
            chunks = reservoir.remaining_chunks(
                chunk_len(self._rate_for(r["id"]), s.target_secs, s.min_len, s.max_len)
            )
            pending = sum(1 for t in tasks if t.state == "pending")
            want = cloud_plan.job_burst_instances(
                ceil_div(chunks, per_instance),
                ceil_div(pending, per_instance),
                burst.max_instances,
                cloud_plan.spend_cap_instances(
                    burst.max_spend, pool.usd_per_hour, pool.min_lifetime_secs
                ),
                r["sensitive"],
            )
            if want > 0:
                self._burst_demand[burst.pool_id] = (
                    self._burst_demand.get(burst.pool_id, 0) + want
                )

    async def _refresh_metrics(self) -> None:
        if self._metrics is None:
            return
        rows = await self._rows("SELECT state::text AS s, count(*) AS n FROM jobs GROUP BY state")
        self._metrics.set_jobs({r["s"]: r["n"] for r in rows})
        self._metrics.tasks_running.set(len(self._inflight))
        self._metrics.agents_connected.set(await self._hub.connected_count())

    # ---- small helpers ----

    def _inflight_jobs(self) -> list[UUID]:
        return sorted(set(self._inflight.values()))

    def _inflight_count_for(self, job_id: UUID) -> int:
        return sum(1 for j in self._inflight.values() if j == job_id)

    def _unsettled(self, job_id: UUID, besides: UUID | None = None) -> bool:
        """Whether any other chunk of the job is running or having its end recorded."""
        return self._inflight_count_for(job_id) > 0 or any(
            j == job_id and t != besides for t, j in self._settling.items()
        )

    async def _cancel_inflight_for(self, job_id: UUID) -> None:
        for task_id, j in list(self._inflight.items()):
            if j == job_id:
                await self._backend.cancel(task_id)

    async def _counts(self, job_id: UUID) -> tuple[int, int]:
        rows = await self._rows(
            "SELECT h.total, h.cracked FROM hashlists h "
            "JOIN jobs j ON j.hashlist_id = h.id WHERE j.id = $1",
            job_id,
        )
        return (rows[0]["total"], rows[0]["cracked"]) if rows else (0, 0)

    async def _job_state(self, job_id: UUID) -> str:
        return await self._val("SELECT state::text FROM jobs WHERE id = $1", job_id) or "error"

    async def _set_task(self, task_id: UUID, state: str) -> None:
        await self._exec(
            "UPDATE tasks SET state = $2::task_state, updated_at = now() WHERE id = $1",
            task_id,
            state,
        )


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _write_lines(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{x}\n" for x in lines), encoding="utf-8")


def _plannable(tasks: list[TaskRow], total_keyspace: int) -> Reservoir:
    """The job's reservoir, without stragglers that already have a helper: carving the
    same tail for a second idle agent would only repeat the first helper's work."""
    r = reservoir_from_rows(tasks, total_keyspace)
    ends = {t.id: t.offset + t.length for t in tasks}
    helped = {
        t.parent_task_id
        for t in tasks
        if t.parent_task_id is not None
        and t.speculative
        and t.state != "failed"
        and ends[t.id] == ends.get(t.parent_task_id)  # not cut short by _retire
    }
    r.in_flight = [c for c in r.in_flight if c.id not in helped]
    return r
