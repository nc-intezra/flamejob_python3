"""Device telemetry. Port of ``telemetry.rs``.

Each sample is appended to ``metric_samples`` and upserted into ``current_devices``,
tagged with the agent that reported it so deleting the agent drops its devices.
"""

from __future__ import annotations

import logging
from uuid import UUID

import asyncpg

from flamejob_api.schemas import DeviceView
from flamejob_runner.host import HostSampler

from .metrics import Metrics

_log = logging.getLogger("flamejob.telemetry")

_INSERT_SAMPLE = (
    "INSERT INTO metric_samples "
    "(name, kind, temp, util, mem_used, mem_total, pstate, power_w, fan, "
    "clock_mhz, mem_clock_mhz, hashrate) "
    "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)"
)

_UPSERT_CURRENT = (
    "INSERT INTO current_devices "
    "(name, kind, temp, util, mem_used, mem_total, pstate, power_w, fan, "
    "clock_mhz, mem_clock_mhz, hashrate, agent_id, updated_at) "
    "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13, now()) "
    "ON CONFLICT (name) DO UPDATE SET "
    "kind=EXCLUDED.kind, temp=EXCLUDED.temp, util=EXCLUDED.util, "
    "mem_used=EXCLUDED.mem_used, mem_total=EXCLUDED.mem_total, pstate=EXCLUDED.pstate, "
    "power_w=EXCLUDED.power_w, fan=EXCLUDED.fan, clock_mhz=EXCLUDED.clock_mhz, "
    "mem_clock_mhz=EXCLUDED.mem_clock_mhz, hashrate=EXCLUDED.hashrate, "
    "agent_id=EXCLUDED.agent_id, updated_at=now()"
)


async def record(
    pool: asyncpg.Pool,
    devices: list[DeviceView],
    agent_id: UUID | None = None,
    metrics: Metrics | None = None,
) -> None:
    if metrics is not None:
        metrics.record_devices(devices)
    async with pool.acquire() as conn:
        for d in devices:
            args = (
                d.name, d.kind, d.temp, d.util, d.mem_used, d.mem_total, d.pstate,
                d.power_w, d.fan, d.clock_mhz, d.mem_clock_mhz, d.hashrate,
            )
            try:
                await conn.execute(_INSERT_SAMPLE, *args)
                await conn.execute(_UPSERT_CURRENT, *args, agent_id)
            except asyncpg.PostgresError as exc:
                # Telemetry never stalls or fails its caller.
                _log.debug("telemetry write for %s failed: %s", d.name, exc)


class Collector:
    """Samples this machine's own GPUs and CPU."""

    def __init__(self, pool: asyncpg.Pool, metrics: Metrics, latest: list[DeviceView]) -> None:
        self._pool = pool
        self._metrics = metrics
        self._latest = latest
        self._sampler = HostSampler()

    async def tick(self) -> None:
        devices = [
            DeviceView.model_validate(m.model_dump()) for m in await self._sampler.devices()
        ]
        self._latest[:] = devices
        await record(self._pool, devices, None, self._metrics)
