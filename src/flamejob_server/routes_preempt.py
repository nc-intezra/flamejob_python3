"""Preemption + priority-override endpoints (the "management decree" lever).

Port of the ``preempt.rs`` handlers. Both act deliberately against fair-share, so
both require ManageScheduling and are audited. The pure guard/split helpers live
in ``preempt``; the scheduler resume + keyspace handoff in ``scheduler``.
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

import asyncpg
from fastapi import APIRouter, Depends, Request, status

from flamejob_api.schemas import (
    JobConfig,
    JobUpdated,
    PreemptRequest,
    PriorityOverrideRequest,
    ScaleRequest,
    ScaleResponse,
)
from flamejob_core import Capability, JobState, roles_have

from .audit import audit
from .auth import AuthUser
from .config import Config
from .deps import get_config, get_pool, require
from .errors import BadRequest, Forbidden, NotFound
from .preempt import MIN_RUN_SECS, SHIELD_FRAC, is_preemptible, overall_progress

router = APIRouter(tags=["jobs"])
_manage_scheduling = require(Capability.MANAGE_SCHEDULING)

@router.post("/jobs/{job_id}/priority", status_code=status.HTTP_202_ACCEPTED)
async def set_priority_override(
    job_id: UUID,
    req: PriorityOverrideRequest,
    user: AuthUser = Depends(_manage_scheduling),
    pool: asyncpg.Pool = Depends(get_pool),
) -> None:
    async with pool.acquire() as conn:
        res = await conn.execute(
            "UPDATE jobs SET priority_override = $2 WHERE id = $1",
            job_id,
            req.priority_override,
        )
    if res.endswith("0"):
        raise NotFound("job not found")
    await audit(
        pool,
        user.id,
        "schedule.priority_override",
        "job",
        str(job_id),
        detail={"override": req.priority_override, "reason": req.reason or ""},
    )


@router.post("/jobs/{job_id}/preempt", status_code=status.HTTP_202_ACCEPTED)
async def preempt_job(
    job_id: UUID,
    req: PreemptRequest,
    request: Request,
    user: AuthUser = Depends(_manage_scheduling),
    pool: asyncpg.Pool = Depends(get_pool),
) -> None:
    reason = req.reason or ""
    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            "SELECT state::text AS state, started_at FROM jobs WHERE id = $1", job_id
        )
        if row is None:
            raise NotFound("job not found")
        if row["state"] != "running":
            raise BadRequest(f"job is {row['state']}, only a running job can be preempted")

        if req.mode == "cancel":
            await conn.execute(
                "UPDATE jobs SET state = 'cancelled', preempt_state = 'cancelled', "
                "preempted_at = now(), preempt_reason = $2, est_completion = NULL WHERE id = $1",
                job_id,
                reason,
            )
        elif req.mode == "requeue":
            # Guards (skippable with force): don't evict a just-started or
            # nearly-finished job.
            if not req.force:
                started = row["started_at"]
                run_secs = (
                    int((datetime.now(timezone.utc) - started).total_seconds())
                    if started is not None
                    else 0
                )
                prog = await overall_progress(conn, job_id)
                if not is_preemptible(run_secs, prog, MIN_RUN_SECS, SHIELD_FRAC):
                    raise BadRequest(
                        "job just started or is near completion — pass force to override"
                    )
            # Optional demotion: hand the remaining keyspace to another pool.
            if req.target_pool_id is not None:
                exists = await conn.fetchval(
                    "SELECT id FROM agent_pools WHERE id = $1", req.target_pool_id
                )
                if exists is None:
                    raise BadRequest("unknown target pool")
                await conn.execute(
                    "UPDATE jobs SET eligible_pool_ids = ARRAY[$2]::uuid[] WHERE id = $1",
                    job_id,
                    req.target_pool_id,
                )
            # Ride the paused->running machinery: 'paused' makes the scheduler stop
            # the in-flight chunks cleanly; preempt_state='requeued' tells its
            # resume path to split the stopped chunks at their offset and
            # re-dispatch the remainder (on the possibly-new pool).
            await conn.execute(
                "UPDATE jobs SET state = 'paused', preempt_state = 'requeued', "
                "preempted_at = now(), preempt_reason = $2, resume_after = now(), "
                "est_completion = NULL WHERE id = $1",
                job_id,
                reason,
            )
        else:
            raise BadRequest(f"mode must be requeue|cancel, got '{req.mode}'")

    state = JobState.CANCELLED if req.mode == "cancel" else JobState.PAUSED
    request.app.state.events.publish(JobUpdated(job_id=job_id, state=state))
    request.app.state.hub.wake.set()
    await audit(
        pool,
        user.id,
        "schedule.preempt",
        "job",
        str(job_id),
        detail={
            "mode": req.mode,
            "target_pool": str(req.target_pool_id) if req.target_pool_id else None,
            "reason": reason,
        },
    )


@router.post("/jobs/{job_id}/scale", status_code=status.HTTP_202_ACCEPTED)
async def scale_job(
    job_id: UUID,
    req: ScaleRequest,
    request: Request,
    user: AuthUser = Depends(_manage_scheduling),
    pool: asyncpg.Pool = Depends(get_pool),
    cfg: Config = Depends(get_config),
) -> ScaleResponse:
    """Widen a running job onto free local agents and/or enrol it for cloud burst."""
    reason = req.reason or ""
    async with pool.acquire() as conn, conn.transaction():
        row = await conn.fetchrow(
            "SELECT j.state::text AS state, j.config, h.sensitive FROM jobs j "
            "JOIN hashlists h ON h.id = j.hashlist_id WHERE j.id = $1 FOR UPDATE OF j",
            job_id,
        )
        if row is None:
            raise NotFound("job not found")
        if row["state"] != "running":
            raise BadRequest(f"job is {row['state']}, only a running job can be scaled")
        burst = req.burst
        pool_name: str | None = None
        if burst is not None:
            if not roles_have(user.roles, Capability.MANAGE_CLOUD):
                raise Forbidden("missing capability MANAGE_CLOUD")
            if row["sensitive"]:
                raise Forbidden(
                    "hashlist is marked sensitive and cannot be bursted to a "
                    "cloud/marketplace pool"
                )
            if burst.max_instances < 0 or not 0 <= burst.max_spend < float("inf"):
                raise BadRequest("burst max_instances and max_spend must be non-negative")
            pool_name = await conn.fetchval(
                "SELECT name FROM agent_pools WHERE id = $1", burst.pool_id
            )
            if pool_name is None:
                raise BadRequest("unknown burst target pool")
            if all(p.agent_pool != pool_name for p in cfg.cloud.pools):
                raise BadRequest(
                    f"pool '{pool_name}' is not a configured cloud pool — nothing to burst onto"
                )
            config = JobConfig.model_validate_json(row["config"])
            config.burst = burst
            await conn.execute(
                "UPDATE jobs SET config = $2::jsonb WHERE id = $1",
                job_id,
                config.model_dump_json(),
            )
    if burst is not None:
        await audit(
            pool,
            user.id,
            "job.scale",
            "job",
            str(job_id),
            detail={
                "kind": "burst",
                "pool_id": str(burst.pool_id),
                "pool_name": pool_name,
                "max_instances": burst.max_instances,
                "max_spend": burst.max_spend,
                "reason": reason,
            },
        )
    if req.add_local:
        await audit(
            pool,
            user.id,
            "job.scale",
            "job",
            str(job_id),
            detail={"kind": "add_local", "reason": reason},
        )
    request.app.state.hub.wake.set()
    return ScaleResponse(job_id=job_id, widened_local=bool(req.add_local), burst=burst)
