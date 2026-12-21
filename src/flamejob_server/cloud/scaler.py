"""Cloud burst autoscaler. Port of ``cloud/scaler.rs``.

Each ``[[cloud.pools]]`` entry is sized to its agent pool's unmet demand, between a
warm floor and a cost ceiling, with a cooldown between actions and a minimum lifetime
per instance.

Unlike the Rust version it adopts only instances flamejob launched (recorded in
``cloud_instances``, or carrying the pool's name prefix). Rust adopts everything the
provider lists, so scale-down could terminate unrelated machines in the same account.
"""

from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import dataclass, field
from uuid import UUID, uuid4

import asyncpg

from flamejob_api.schemas import CloudPoolStatusView

from ..config import CloudPoolCfg, Config
from ..hub import AgentHub
from ..reservoir import ceil_div
from .driver import CloudDriver, CloudError, Instance, InstanceSpec, InstanceState
from .nebius import NebiusDriver
from .plan import PoolDemand, plan_with_burst
from .runpod import RunPodDriver

_log = logging.getLogger("flamejob.cloud")

MAX_STEP_PER_TICK = 10  # bounds the cost of one bad reading


def build_driver(cfg: CloudPoolCfg) -> CloudDriver:
    key = os.environ.get(cfg.api_key_env)
    if not key:
        raise CloudError(f"API key env var {cfg.api_key_env} is not set for pool {cfg.name}")
    if cfg.provider == "runpod":
        return RunPodDriver(key)
    if cfg.provider == "nebius":
        return NebiusDriver(key, cfg.options)
    raise CloudError(
        f"unsupported cloud provider '{cfg.provider}' (supported: runpod, nebius)"
    )


def instance_spec(cfg: CloudPoolCfg, token: str) -> InstanceSpec:
    env = {"FJ_POOL": cfg.agent_pool}
    if cfg.server_endpoint:
        env["FJ_SERVER"] = cfg.server_endpoint
    enroll = os.environ.get(cfg.enroll_token_env, "") if cfg.enroll_token_env else ""
    if enroll:
        env["FJ_ENROLL_TOKEN"] = enroll
    env["FJ_INSTANCE_TOKEN"] = token  # echoed in Hello, tying the agent to the instance
    return InstanceSpec(
        gpu=cfg.gpu,
        count=max(cfg.gpus_per_instance, 1),
        image=cfg.image,
        name_prefix=f"fj-{cfg.name}",
        env=env,
        interruptible=cfg.interruptible,
    )


@dataclass
class PoolRuntime:
    cfg: CloudPoolCfg
    driver: CloudDriver
    owned: dict[str, float] = field(default_factory=dict)  # instance id -> first seen
    last_action: float | None = None
    last_event: tuple[str, int, int] | None = None  # kind, count, epoch


class Autoscaler:
    def __init__(
        self,
        pool: asyncpg.Pool,
        cfg: Config,
        hub: AgentHub,
        burst_demand: dict[UUID, int],
        status: dict[str, CloudPoolStatusView],
        drivers: dict[str, CloudDriver] | None = None,
    ) -> None:
        self._pool = pool
        self._hub = hub
        self._burst = burst_demand
        self._status = status
        self.pools: list[PoolRuntime] = []
        for pc in cfg.cloud.pools:
            try:
                driver = drivers[pc.name] if drivers is not None else build_driver(pc)
            except CloudError as exc:
                _log.warning("cloud pool %s disabled: %s", pc.name, exc)
                continue
            self.pools.append(PoolRuntime(cfg=pc, driver=driver))

    async def tick(self) -> None:
        for rt in self.pools:
            try:
                await self._tick_pool(rt)
            except Exception as exc:  # one provider's outage must not stop the others
                _log.warning("cloud pool %s: %s", rt.cfg.name, exc)

    async def _tick_pool(self, rt: PoolRuntime) -> None:
        cfg = rt.cfg
        live = await self._ours(cfg, [i for i in await rt.driver.list() if i.is_live()])
        now = time.monotonic()
        rt.owned = {i.id: rt.owned.get(i.id, now) for i in live}
        async with self._pool.acquire() as conn:
            await conn.execute(
                "UPDATE cloud_instances SET state = 'stopped' "
                "WHERE pool_id = $1 AND state <> 'stopped' "
                "AND NOT (instance_id = ANY($2::text[]))",
                cfg.name,
                list(rt.owned),
            )
            pool_id = await conn.fetchval(
                "SELECT id FROM agent_pools WHERE name = $1", cfg.agent_pool
            )
        running = sum(1 for i in live if i.state is InstanceState.RUNNING)
        if pool_id is None:
            self._write_status(rt, running, 0, 0)
            return
        per = max(cfg.gpus_per_instance, 1)
        demand = PoolDemand(
            pending=ceil_div(await self._pending(pool_id), per),
            free=await self._free(pool_id) // per,
            owned=len(rt.owned),
            min=max(cfg.min, 0),
            max=max(cfg.max, 0),
        )
        burst = self._burst.get(pool_id, 0)
        plan = plan_with_burst(demand, burst)
        cooling = rt.last_action is not None and now - rt.last_action < cfg.cooldown_secs
        if not plan.is_noop() and not cooling:
            if plan.launch > 0:
                n = await self._launch(rt, min(plan.launch, MAX_STEP_PER_TICK), burst > 0)
                await self._acted(rt, "scale_up", n, demand)
            else:
                n = await self._terminate(rt, min(plan.terminate, MAX_STEP_PER_TICK), now)
                await self._acted(rt, "scale_down", n, demand)
        self._write_status(rt, running, demand.pending, demand.free)

    async def _ours(self, cfg: CloudPoolCfg, live: list[Instance]) -> list[Instance]:
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT instance_id FROM cloud_instances WHERE pool_id = $1", cfg.name
            )
        recorded = {r["instance_id"] for r in rows}
        prefix = f"fj-{cfg.name}-"
        return [
            i
            for i in live
            if i.id in recorded
            # The suffix is 8 hex digits: pool "a" must not claim pool "a-b"'s.
            or (i.name is not None and i.name.startswith(prefix) and len(i.name) == len(prefix) + 8)
        ]

    async def _pending(self, pool_id: UUID) -> int:
        async with self._pool.acquire() as conn:
            return int(
                await conn.fetchval(
                    "SELECT count(*) FROM tasks t JOIN jobs j ON j.id = t.job_id "
                    "JOIN hashlists h ON h.id = j.hashlist_id "
                    "WHERE t.state = 'pending' AND j.state = 'running' AND NOT h.sensitive "
                    "AND (j.eligible_pool_ids = '{}' OR $1 = ANY(j.eligible_pool_ids))",
                    pool_id,
                )
            )

    async def _free(self, pool_id: UUID) -> int:
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT agent_id FROM agent_pool_members WHERE pool_id = $1", pool_id
            )
        free = await self._hub.free_slots_by_agent()
        return sum(free.get(r["agent_id"], 0) for r in rows)

    async def _launch(self, rt: PoolRuntime, n: int, burst_driven: bool) -> int:
        launched = 0
        for _ in range(n):
            token = str(uuid4())
            try:
                inst = await rt.driver.launch(instance_spec(rt.cfg, token))
            except CloudError as exc:  # capacity, quota or auth: retry next tick
                _log.warning("cloud launch in pool %s failed: %s", rt.cfg.name, exc)
                break
            rt.owned[inst.id] = time.monotonic()
            launched += 1
            async with self._pool.acquire() as conn:
                await conn.execute(
                    "INSERT INTO cloud_instances (instance_id, provider, pool_id, launch_token, "
                    "launched_at, min_lifetime_until, state, triggering_actor) "
                    "VALUES ($1, $2, $3, $4, now(), now() + make_interval(secs => $5), "
                    "'pending', $6) ON CONFLICT (instance_id) DO NOTHING",
                    inst.id,
                    rt.cfg.provider,
                    rt.cfg.name,
                    token,
                    float(rt.cfg.min_lifetime_secs),
                    "burst" if burst_driven else "system",
                )
        return launched

    async def _terminate(self, rt: PoolRuntime, n: int, now: float) -> int:
        idle = await self._idle(rt.cfg.name)
        old_enough = [
            (iid not in idle, seen, iid)
            for iid, seen in rt.owned.items()
            if now - seen >= rt.cfg.min_lifetime_secs
        ]
        terminated = 0
        for _, _, iid in sorted(old_enough)[:n]:  # idle first, then oldest
            try:
                await rt.driver.terminate(iid)
            except CloudError as exc:
                _log.warning("%s", exc)
                continue
            rt.owned.pop(iid, None)
            terminated += 1
            async with self._pool.acquire() as conn:
                await conn.execute(
                    "UPDATE cloud_instances SET state = 'stopped' WHERE instance_id = $1", iid
                )
        return terminated

    async def _idle(self, pool_name: str) -> set[str]:
        busy = await self._hub.running_task_agents()
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT instance_id, agent_id FROM cloud_instances "
                "WHERE pool_id = $1 AND state <> 'stopped'",
                pool_name,
            )
        return {r["instance_id"] for r in rows if r["agent_id"] not in busy}

    async def _acted(self, rt: PoolRuntime, kind: str, n: int, demand: PoolDemand) -> None:
        if n == 0:
            return
        rt.last_action = time.monotonic()
        rt.last_event = (kind, n, int(time.time()))
        _log.info("cloud pool %s: %s %d", rt.cfg.name, kind, n)
        async with self._pool.acquire() as conn:
            await conn.execute(
                "INSERT INTO audit_events "
                "(actor_user_id, action, target_type, target_id, outcome, detail) "
                "VALUES (NULL, $1, 'cloud_pool', $2, 'ok', $3::jsonb)",
                f"cloud.{kind}",
                rt.cfg.name,
                json.dumps(
                    {
                        "provider": rt.cfg.provider,
                        "agent_pool": rt.cfg.agent_pool,
                        "count": n,
                        "pending": demand.pending,
                        "free": demand.free,
                        "owned": demand.owned,
                        "min": demand.min,
                        "max": demand.max,
                    }
                ),
            )

    def _write_status(self, rt: PoolRuntime, running: int, pending: int, free: int) -> None:
        kind, count, at = rt.last_event or (None, None, None)
        self._status[rt.cfg.name] = CloudPoolStatusView(
            name=rt.cfg.name,
            provider=rt.cfg.provider,
            agent_pool=rt.cfg.agent_pool,
            min=max(rt.cfg.min, 0),
            max=max(rt.cfg.max, 0),
            owned=len(rt.owned),
            running=running,
            pending=pending,
            free=free,
            last_action=kind,
            last_action_count=count,
            last_action_at=at,
        )
