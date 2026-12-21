"""Telemetry read endpoints. Ports list_devices + device_history (ViewStats)."""

from __future__ import annotations

import asyncpg
from fastapi import APIRouter, Depends, Request

from flamejob_api.schemas import DeviceSample, DeviceView
from flamejob_core import Capability

from . import queries
from .config import Config
from .deps import get_config, get_pool, require

router = APIRouter(tags=["telemetry"])
_view_stats = require(Capability.VIEW_STATS)


@router.get("/devices")
async def list_devices(
    request: Request,
    _user: object = Depends(_view_stats),
    pool: asyncpg.Pool = Depends(get_pool),
) -> list[DeviceView]:
    async with pool.acquire() as conn:
        devices = await queries.list_devices(conn)
    return devices or request.app.state.devices  # before the first sample is stored


# Names contain slashes: an agent's devices are "agent/GPU name".
@router.get("/devices/{name:path}/history")
async def device_history(
    name: str,
    _user: object = Depends(_view_stats),
    pool: asyncpg.Pool = Depends(get_pool),
    cfg: Config = Depends(get_config),
) -> list[DeviceSample]:
    async with pool.acquire() as conn:
        return await queries.device_history(conn, cfg, name)
