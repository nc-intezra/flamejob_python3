"""The control plane's FastAPI application."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import UUID

import asyncpg
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.websockets import WebSocket

from flamejob_api.schemas import CloudPoolStatusView, DeviceView
from flamejob_db import create_pool

from . import (
    routes_admin,
    routes_agent,
    routes_auth,
    routes_files,
    routes_hashlists,
    routes_job_writes,
    routes_jobs,
    routes_meta,
    routes_pools,
    routes_preempt,
    routes_rerun,
    routes_settings,
    routes_telemetry,
)
from .cloud.scaler import Autoscaler
from .config import Config
from .crypto import Cipher, key_from_config
from .directory import routes as routes_directory
from .errors import ApiResponse, install_error_handlers
from .events import EventBus
from .hub import AgentHub
from .listeners import SiteHttps
from .metrics import Metrics
from .ratelimit import LoginThrottle
from .runtime import Leader, PeriodicTask, Service
from .scheduler import Scheduler
from .telemetry import Collector
from .version import version

_ROUTERS = (
    routes_meta,
    routes_auth,
    routes_admin,
    routes_settings,
    routes_directory,
    routes_pools,
    routes_jobs,
    routes_job_writes,
    routes_rerun,
    routes_preempt,
    routes_hashlists,
    routes_files,
    routes_telemetry,
    routes_agent,
)


_TAGS = [
    {"name": "auth", "description": "Login and identity"},
    {"name": "jobs", "description": "Job queue and control"},
    {"name": "hashlists", "description": "Hashlists and cracked results"},
    {"name": "files", "description": "Wordlist / rule / mask uploads"},
    {"name": "telemetry", "description": "Device metrics"},
    {"name": "agents", "description": "Distributed worker fleet"},
    {"name": "directory", "description": "AD/LDAP directory auth, pools and quotas"},
    {"name": "cloud", "description": "Cloud burst autoscaler"},
    {"name": "meta", "description": "Health, settings and events"},
]


def _leader(app: FastAPI, cfg: Config, pool: asyncpg.Pool) -> Leader:
    state = app.state
    burst_demand: dict[UUID, int] = {}

    def services() -> list[Service]:
        out: list[Service] = [
            Scheduler(
                pool,
                cfg,
                state.hub,
                state.cipher,
                events=state.events,
                metrics=state.metrics,
                burst_demand=burst_demand,
            )
        ]
        if cfg.telemetry.enabled:
            collector = Collector(pool, state.metrics, state.devices)
            interval = max(cfg.telemetry.sample_interval_secs, 1)
            out.append(PeriodicTask("telemetry", interval, collector.tick))
        if cfg.cloud.enabled and cfg.cloud.pools:
            scaler = Autoscaler(pool, cfg, state.hub, burst_demand, state.cloud_status)
            out.append(PeriodicTask("cloud autoscaler", max(cfg.cloud.poll_secs, 1), scaler.tick))
        return out

    async def on_lost() -> None:
        # The next leader has its own hub: send the agents to find it.
        for ws in list(state.agent_sockets):
            await ws.close(code=1012)

    return Leader(cfg, services, on_lost)


def create_app(cfg: Config | None = None) -> FastAPI:
    cfg = cfg or Config()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        pool = await create_pool(cfg.database.dsn, cfg.database.max_connections)
        app.state.pool = pool
        leader = app.state.leader = _leader(app, cfg, pool)
        try:
            await leader.start()
            yield
        finally:
            await leader.stop()
            await pool.close()

    app = FastAPI(
        title="flamejob",
        description="Distributed hashcat queue API",
        license_info={"name": "MIT", "identifier": "MIT"},
        openapi_tags=_TAGS,
        version=version(),
        lifespan=lifespan,
        docs_url=None,  # /docs is the bundled RapiDoc page
        redoc_url=None,
        default_response_class=ApiResponse,
    )
    state = app.state
    state.cfg = cfg
    state.cipher = Cipher(key_from_config(cfg))
    state.hub = AgentHub()
    state.events = EventBus()
    state.metrics = Metrics()
    state.login_throttle = LoginThrottle()
    state.site_https = SiteHttps(cfg)
    devices: list[DeviceView] = []
    state.devices = devices
    cloud_status: dict[str, CloudPoolStatusView] = {}
    state.cloud_status = cloud_status
    agent_sockets: set[WebSocket] = set()
    state.agent_sockets = agent_sockets

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.web.allowed_origins or ["*"],
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )
    install_error_handlers(app)
    for module in _ROUTERS:
        app.include_router(module.router)
    return app
