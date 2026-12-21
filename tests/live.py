"""A real control plane on a loopback port, and scripted agents to drive it."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import socket
import uuid
from collections.abc import Callable
from types import TracebackType
from typing import Any

import asyncpg
import httpx
import uvicorn
import websockets

from flamejob_db import create_pool
from flamejob_server.app import create_app
from flamejob_server.bootstrap import ensure_superadmin
from flamejob_server.config import (
    AuthCfg,
    CloudCfg,
    Config,
    DatabaseCfg,
    HashcatCfg,
    SchedulerCfg,
    TelemetryCfg,
)
from mock_agent import gen_csr

PASSWORD = "live-bootstrap-pw"
os.environ["FJ_BOOTSTRAP_PASSWORD"] = PASSWORD
HASH = "5f4dcc3b5aa765d61d8327deb882cf99"


class Live:
    """``async with Live(dsn, data_dir) as s``: ``s.http`` is signed in as superadmin."""

    def __init__(self, dsn: str, data_dir: object, cloud: CloudCfg | None = None, **sched: Any):
        opts: dict[str, Any] = {
            "runner": "remote", "target_secs": 1, "cold_rate": 1000, "chunk_min_len": 100,
            "reslice_cooldown_secs": 0, **sched,
        }
        self.cfg = Config(
            database=DatabaseCfg(dsn=dsn),
            auth=AuthCfg(jwt_secret="live-secret-0123456789abcdef0123456789"),
            hashcat=HashcatCfg(data_dir=str(data_dir)),
            scheduler=SchedulerCfg(**opts),
            telemetry=TelemetryCfg(enabled=False),
            cloud=cloud or CloudCfg(),
        )

    async def __aenter__(self) -> Live:
        pool = await create_pool(self.cfg.database.dsn, 2)
        await ensure_superadmin(pool)
        await pool.close()
        self.app = create_app(self.cfg)
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{sock.getsockname()[1]}"
        config = uvicorn.Config(self.app, log_config=None, timeout_graceful_shutdown=1)
        self.server = uvicorn.Server(config)
        self.server.capture_signals = _no_signals  # type: ignore[method-assign,assignment]
        self.task = asyncio.create_task(self.server.serve(sockets=[sock]))
        while not self.server.started:
            await asyncio.sleep(0.01)
        self.pg = await asyncpg.connect(self.cfg.database.dsn)
        self.http = httpx.AsyncClient(base_url=self.url, timeout=20)
        r = await self.http.post(
            "/auth/login", json={"username": "superadmin", "password": PASSWORD}
        )
        r.raise_for_status()
        self.http.headers["authorization"] = f"Bearer {r.json()['token']}"
        return self

    async def __aexit__(
        self, t: type[BaseException] | None, e: BaseException | None, tb: TracebackType | None
    ) -> None:
        await self.http.aclose()
        await self.pg.close()
        self.server.should_exit = True
        await self.task

    async def ok(self, method: str, path: str, **kw: Any) -> Any:
        r = await self.http.request(method, path, **kw)
        assert r.is_success, f"{method} {path}: {r.status_code} {r.text}"
        return r.json() if r.content else None

    async def as_user(self, name: str, role: str) -> httpx.AsyncClient:
        body = {"username": name, "password": "pw-123456", "roles": [role]}
        await self.ok("POST", "/admin/users", json=body)
        c = httpx.AsyncClient(base_url=self.url, timeout=20)
        r = await c.post("/auth/login", json={"username": name, "password": "pw-123456"})
        c.headers["authorization"] = f"Bearer {r.json()['token']}"
        return c

    async def hashlist(self, hashes: str = HASH, **kw: Any) -> str:
        h = await self.ok("POST", "/hashlists", json={"name": "h", "hash_type": 0, **kw})
        await self.ok("POST", f"/hashlists/{h['id']}/hashes", content=hashes + "\n")
        return str(h["id"])

    async def job(self, mask: str = "?d?d?d?d", hashlist: str | None = None, **cfg: Any) -> str:
        body = {
            "name": "j",
            "hashlist_id": hashlist or await self.hashlist(),
            "attack_mode": 3,
            "config": {"mask": mask, **cfg},
        }
        return str((await self.ok("POST", "/jobs", json=body))["id"])

    async def file(self, name: str, content: bytes, kind: str = "wordlist") -> str:
        r = await self.ok("POST", "/files", files={"file": (name, content)}, data={"kind": kind})
        return str(r["id"])

    async def wait(self, job: str, *states: str, secs: float = 15) -> dict[str, Any]:
        want = states or ("completed", "exhausted", "error", "cancelled")
        for _ in range(int(secs / 0.02)):
            view: dict[str, Any] = await self.ok("GET", f"/jobs/{job}")
            if view["state"] in want:
                return view
            await asyncio.sleep(0.02)
        raise AssertionError(f"job still {view['state']}, wanted {want}; {await self.tasks(job)}")

    async def tasks(self, job: str) -> list[dict[str, Any]]:
        rows = await self.pg.fetch(
            "SELECT id, keyspace_offset AS off, keyspace_len AS len, state::text AS state, "
            "progress, speculative, failures, last_error, last_error_agent FROM tasks "
            "WHERE job_id = $1 ORDER BY keyspace_offset, speculative",
            uuid.UUID(job),
        )
        return [dict(r) for r in rows]


class _no_signals:
    def __enter__(self) -> None: ...
    def __exit__(self, *a: object) -> None: ...


async def enroll(live: Live, name: str) -> tuple[str, str]:
    """(agent id, certificate PEM)."""
    claim = await live.ok("POST", "/admin/agent-claims", json={"name": name})
    _, csr = gen_csr(name)
    body = {"claim_token": claim["claim_token"], "name": name, "csr_pem": csr}
    r = await live.ok("POST", "/agent/enroll", json=body)
    return r["agent_id"], r["cert_pem"]


class MockAgent:
    """Searches chunks at ``rate`` indices a second. ``runs`` records what it really did."""

    def __init__(
        self,
        live: Live,
        name: str = "gpu",
        keyspace: int | str = 1000,
        rate: int = 100_000,
        slots: int = 1,
        fail: Callable[[dict[str, Any]], str | None] = lambda task: None,
        instance_token: str = "",
        gap_free: bool = True,  # False: like a Rust agent, doesn't report ``searched``
    ) -> None:
        self.live, self.name, self.keyspace, self.rate = live, name, keyspace, rate
        self.slots, self.fail, self.instance_token = slots, fail, instance_token
        self.gap_free = gap_free
        self.runs: list[list[int]] = []  # [offset, searched]
        self.tasks: list[dict[str, Any]] = []
        self.current: dict[str, asyncio.Task[None]] = {}

    async def __aenter__(self) -> MockAgent:
        self.id, self.cert = await enroll(self.live, self.name)
        await self.connect()
        return self

    async def connect(self) -> None:
        self.ws = await websockets.connect(
            self.live.url.replace("http", "ws") + "/agent/stream", max_size=None
        )
        await self.send(
            type="hello", name=self.name, cert_pem=self.cert, os="linux",
            instance_token=self.instance_token,
        )
        self.loop = asyncio.create_task(self._loop())

    async def __aexit__(self, *a: object) -> None:
        await self.close()

    async def close(self) -> None:
        for t in self.current.values():
            t.cancel()
        self.loop.cancel()
        await self.ws.close()

    async def send(self, **msg: Any) -> None:
        await self.ws.send(json.dumps(msg))

    async def _loop(self) -> None:
        async for raw in self.ws:
            m = json.loads(raw)
            if m["type"] == "welcome":
                await self.send(type="ready", slots=self.slots)
            elif m["type"] == "compute_keyspace":
                failed = isinstance(self.keyspace, str)
                await self.send(
                    type="keyspace", req_id=m["req_id"], value=0 if failed else self.keyspace,
                    error=self.keyspace if failed else None,
                )
            elif m["type"] == "assign":
                self.tasks.append(m["task"])
                tid = m["task"]["task_id"]
                self.current[tid] = asyncio.create_task(self._run(m["task"]))
            elif m["type"] == "cancel" and m["task_id"] in self.current:
                self.current[m["task_id"]].cancel()

    async def _run(self, t: dict[str, Any]) -> None:
        tid, n, done = t["task_id"], t["keyspace_len"], 0
        run = [t["keyspace_offset"], 0]
        self.runs.append(run)
        error = self.fail(t)
        if error is not None:
            await self.send(type="task_done", task_id=tid, state="failed", error=error)
            return
        try:
            while done < n:
                await asyncio.sleep(0.02)
                done = min(n, done + max(int(self.rate * 0.02), 1))
                run[1] = done
                await self.send(
                    type="progress", task_id=tid, progress=done / n, speed=self.rate,
                    recovered=0, state="running",
                    **({"searched": done} if self.gap_free else {}),
                )
            await self.send(type="task_done", task_id=tid, state="done")
        except asyncio.CancelledError:
            # What fj-agent sends for a killed run.
            with contextlib.suppress(websockets.ConnectionClosed):
                await self.send(type="task_done", task_id=tid, state="running")
        except websockets.ConnectionClosed:
            pass


def searched(agents: list[MockAgent], keyspace: int) -> tuple[float, float]:
    """(fraction of the keyspace covered, total work / keyspace)."""
    spans = sorted((o, o + d) for a in agents for o, d in a.runs)
    covered = reached = 0
    for start, end in spans:
        covered += max(0, end - max(start, reached))
        reached = max(reached, end)
    return covered / keyspace, sum(e - s for s, e in spans) / keyspace
