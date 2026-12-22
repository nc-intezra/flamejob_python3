"""Agent-facing endpoints. Port of the agent.rs WS handler + enrollment.

- ``POST /agent/enroll`` — consume a claim token, sign the CSR, store the
  fingerprint (the claim token is the credential; no bearer auth).
- ``POST /admin/agent-claims`` — mint a one-time enrollment token (ManageAgents).
- ``WS /agent/stream`` — first frame ``Hello`` is authenticated by cert
  fingerprint; then telemetry/results/keyspace frames are dispatched to the hub.
"""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
import string
from uuid import UUID

import asyncpg
from fastapi import APIRouter, Depends, Request, WebSocket, WebSocketDisconnect, status
from fastapi.responses import FileResponse
from pydantic import TypeAdapter, ValidationError
from starlette.datastructures import State

from flamejob_api.agent import (
    AgentClaim,
    AgentClaimCreate,
    AgentError,
    AgentInfo,
    AgentMsg,
    Cracked,
    EnrollRequest,
    EnrollResponse,
    Hello,
    Keyspace,
    Metrics,
    Progress,
    Ready,
    Rejected,
    ServerMsg,
    TaskDone,
    Welcome,
)
from flamejob_api.schemas import DeviceView, HashCracked
from flamejob_core import Capability, StatusUpdate, TaskState, redact_error

from . import ingest, telemetry
from .audit import audit
from .auth import AuthUser
from .config import Config
from .deps import get_config, get_hub, get_pool, require, require_any
from .errors import BadRequest, Conflict, NotFound, Unauthorized
from .hub import AgentHub
from .pki import Pki, fingerprint_of_pem

router = APIRouter(tags=["agents"])
_log = logging.getLogger("flamejob.agent")

_AGENT_MSG: TypeAdapter[AgentMsg] = TypeAdapter(AgentMsg)
_ALPHANUM = string.ascii_letters + string.digits
_manage_agents = require(Capability.MANAGE_AGENTS)


def _parse_task_state(s: str) -> TaskState:
    # Matches agent.rs parse_task_state: unknown → Running (not Pending).
    try:
        return TaskState(s)
    except ValueError:
        return TaskState.RUNNING


# ---- enrollment (HTTP) ----


@router.post("/agent/enroll")
async def enroll(
    req: EnrollRequest,
    pool: asyncpg.Pool = Depends(get_pool),
    cfg: Config = Depends(get_config),
) -> EnrollResponse:
    async with pool.acquire() as conn, conn.transaction():
        # Locked, so one token can't enroll two agents at once.
        claim = await conn.fetchrow(
            "SELECT name FROM agent_claims WHERE token = $1 AND used_at IS NULL FOR UPDATE",
            req.claim_token,
        )
        if claim is None:
            raise Unauthorized("invalid or used claim token")
        pki: Pki = Pki.load_or_create(cfg.hashcat.data_dir)
        try:
            cert_pem, fingerprint = pki.sign_csr(req.csr_pem)
        except ValueError as exc:
            raise BadRequest(f"csr: {exc}") from exc
        agent_id = await conn.fetchval(
            "INSERT INTO agents (name, fingerprint, status) "
            "VALUES ($1, $2, 'enrolled') RETURNING id",
            req.name,
            fingerprint,
        )
        await conn.execute(
            "UPDATE agent_claims SET used_at = now() WHERE token = $1", req.claim_token
        )
    return EnrollResponse(agent_id=agent_id, cert_pem=cert_pem, ca_pem=pki.ca_pem)


@router.post("/admin/agent-claims", status_code=status.HTTP_201_CREATED)
async def create_claim(
    body: AgentClaimCreate,
    user: AuthUser = Depends(_manage_agents),
    pool: asyncpg.Pool = Depends(get_pool),
) -> AgentClaim:
    token = "".join(secrets.choice(_ALPHANUM) for _ in range(32))
    async with pool.acquire() as conn:
        await conn.execute(
            "INSERT INTO agent_claims (token, name, created_by) VALUES ($1, $2, $3)",
            token,
            body.name,
            user.id,
        )
    return AgentClaim(claim_token=token, name=body.name)


# ---- fleet administration ----


@router.get("/agents")
async def list_agents(
    _user: AuthUser = Depends(require_any([Capability.VIEW_STATS, Capability.MANAGE_AGENTS])),
    pool: asyncpg.Pool = Depends(get_pool),
    hub: AgentHub = Depends(get_hub),
) -> list[AgentInfo]:
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            "SELECT id, name, status, enrolled_at, last_seen, os FROM agents ORDER BY enrolled_at"
        )
    live = await hub.live()

    def status_of(r: asyncpg.Record) -> str:
        conn_state = live.get(r["id"])
        if r["status"] == "revoked":
            return "error"
        if conn_state is None:
            return "away"
        if conn_state.errored:
            return "error"
        return "busy" if conn_state.busy else "online"

    return [AgentInfo(**{**dict(r), "status": status_of(r)}) for r in rows]


@router.delete("/agents/{agent_id}", status_code=204)
async def delete_agent(
    agent_id: UUID,
    user: AuthUser = Depends(_manage_agents),
    pool: asyncpg.Pool = Depends(get_pool),
    hub: AgentHub = Depends(get_hub),
) -> None:
    if agent_id in await hub.live():
        raise Conflict("agent is online; take it offline before deleting")
    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            "DELETE FROM agents WHERE id = $1 RETURNING name, fingerprint", agent_id
        )
    if row is None:
        raise NotFound("agent not found")
    await audit(pool, user.id, "agent.delete", "agent", str(agent_id), detail=dict(row))


async def _agent_for_cert(conn: asyncpg.Connection, cert_pem: str) -> UUID | None:
    """The enrolled agent this certificate belongs to. Raises ValueError if unreadable."""
    agent_id: UUID | None = await conn.fetchval(
        "SELECT id FROM agents WHERE fingerprint = $1 AND status <> 'revoked'",
        fingerprint_of_pem(cert_pem),
    )
    return agent_id


@router.get("/agent/files/{file_id}", response_class=FileResponse)
async def download_file(
    file_id: UUID, request: Request, pool: asyncpg.Pool = Depends(get_pool)
) -> FileResponse:
    """A wordlist or rule file, for an enrolled agent (certificate in ``x-agent-cert``)."""
    cert_hex = request.headers.get("x-agent-cert")
    if cert_hex is None:
        raise Unauthorized("missing agent certificate")
    async with pool.acquire() as conn:
        try:
            cert_pem = bytes.fromhex(cert_hex).decode()
        except ValueError as exc:
            raise Unauthorized("bad certificate encoding") from exc
        try:
            agent_id = await _agent_for_cert(conn, cert_pem)
        except ValueError as exc:
            raise Unauthorized("bad certificate") from exc
        if agent_id is None:
            raise Unauthorized("certificate not enrolled")
        path = await conn.fetchval("SELECT path FROM files WHERE id = $1", file_id)
    if path is None:
        raise NotFound("file not found")
    if not await asyncio.to_thread(os.path.isfile, path):
        raise NotFound("file unavailable")
    return FileResponse(path, media_type="application/octet-stream")


# ---- WebSocket ----


async def _reject(ws: WebSocket, reason: str) -> None:
    try:
        await ws.send_text(Rejected(reason=reason).model_dump_json())
        await ws.close()
    except (WebSocketDisconnect, RuntimeError):
        pass


async def _writer(ws: WebSocket, queue: asyncio.Queue[ServerMsg]) -> None:
    try:
        while True:
            msg = await queue.get()
            await ws.send_text(msg.model_dump_json())
    except (WebSocketDisconnect, RuntimeError, asyncio.CancelledError):
        return


async def _finish(
    hub: AgentHub, task_id: UUID, state: TaskState, error: str | None
) -> None:
    sink = await hub.sink_for(task_id)
    if sink is not None:
        await sink.put(
            StatusUpdate(
                task_id=task_id,
                progress=1.0 if state is TaskState.DONE else 0.0,
                speed=0,
                recovered=0,
                state=state,
                error=redact_error(error) if error is not None else None,
            )
        )
    await hub.finish_task(task_id)


async def _record_error_agent(pool: asyncpg.Pool, task_id: UUID, agent_name: str) -> None:
    async with pool.acquire() as conn:
        await conn.execute(
            "UPDATE tasks SET last_error_agent = $2 WHERE id = $1", task_id, agent_name
        )


async def _handle(
    state: State, agent_id: UUID, agent_name: str, msg: AgentMsg
) -> None:
    hub: AgentHub = state.hub
    pool: asyncpg.Pool = state.pool
    if isinstance(msg, Ready):
        await hub.set_ready(agent_id, msg.slots)
    elif isinstance(msg, Keyspace):
        await hub.fulfill_keyspace(msg.req_id, msg.value, msg.error)
    elif isinstance(msg, Progress):
        sink = await hub.sink_for(msg.task_id)
        if sink is not None:
            await sink.put(
                StatusUpdate(
                    task_id=msg.task_id,
                    progress=msg.progress,
                    speed=msg.speed,
                    recovered=msg.recovered,
                    eta=msg.eta,
                    state=_parse_task_state(msg.state),
                    searched=msg.searched,
                )
            )
    elif isinstance(msg, Cracked):
        found = await ingest.import_cracked(pool, state.cipher, msg.task_id, msg.items)
        if found is not None:
            for h in found[1]:
                state.events.publish(HashCracked(hashlist_id=found[0], hash=h))
    elif isinstance(msg, Metrics):
        devices = [
            DeviceView(**{**m.model_dump(), "name": f"{agent_name}/{m.name}"})
            for m in msg.samples
        ]
        await telemetry.record(pool, devices, agent_id, state.metrics)
    elif isinstance(msg, TaskDone):
        if msg.error is not None:
            await _record_error_agent(pool, msg.task_id, agent_name)
        await _finish(hub, msg.task_id, _parse_task_state(msg.state), msg.error)
    elif isinstance(msg, AgentError):
        _log.warning("agent %s reported an error: %s", agent_name, redact_error(msg.message))
        await hub.mark_error(agent_id)
        if msg.task_id is not None:
            await _record_error_agent(pool, msg.task_id, agent_name)
            await _finish(hub, msg.task_id, TaskState.FAILED, msg.message)
    # Hello mid-stream is ignored.


@router.websocket("/agent/stream")
async def agent_stream(ws: WebSocket) -> None:
    state = ws.app.state
    if not state.leader.active:
        # Only the leader schedules. Refusing the upgrade makes the agent retry, and
        # its load balancer or the next leader picks it up.
        await ws.close(code=1013)
        return
    await ws.accept()
    pool: asyncpg.Pool = state.pool
    hub: AgentHub = state.hub
    try:
        hello = _AGENT_MSG.validate_json(await ws.receive_text())
    except WebSocketDisconnect:
        return
    except (ValidationError, KeyError):
        await _reject(ws, "expected hello frame")
        return
    if not isinstance(hello, Hello):
        await _reject(ws, "expected hello frame")
        return
    async with pool.acquire() as conn:
        try:
            agent_id = await _agent_for_cert(conn, hello.cert_pem)
        except (ValueError, TypeError):
            await _reject(ws, "bad certificate")
            return
        if agent_id is None:
            await _reject(ws, "certificate not enrolled")
            return
        await conn.execute(
            "UPDATE agents SET status = 'online', last_seen = now(), "
            "os = COALESCE(NULLIF($2, ''), os) WHERE id = $1",
            agent_id,
            hello.os,
        )
        if hello.instance_token:
            await conn.execute(
                "UPDATE cloud_instances SET agent_id = $1, state = 'running' "
                "WHERE launch_token = $2",
                agent_id,
                hello.instance_token,
            )

    sendq: asyncio.Queue[ServerMsg] = asyncio.Queue(maxsize=64)
    # Through the queue: an agent that is already gone must still be marked offline below.
    sendq.put_nowait(Welcome(agent_id=agent_id))
    await hub.register(agent_id, hello.name, sendq)
    _log.info("agent %s connected (%s)", hello.name, hello.os or "unknown os")
    writer = asyncio.create_task(_writer(ws, sendq))
    sockets: set[WebSocket] = state.agent_sockets
    sockets.add(ws)
    try:
        while True:
            text = await ws.receive_text()
            try:
                msg = _AGENT_MSG.validate_json(text)
            except ValidationError:
                continue
            try:
                await _handle(state, agent_id, hello.name, msg)
            except (asyncpg.PostgresError, asyncpg.InterfaceError, OSError):
                # A database hiccup must not drop the agent and fail its chunks.
                _log.warning("handling a %s frame failed", msg.type, exc_info=True)
    except (WebSocketDisconnect, RuntimeError, KeyError):
        pass
    finally:
        sockets.discard(ws)
        writer.cancel()
        if await hub.disconnect(agent_id, sendq):
            _log.info("agent %s disconnected", hello.name)
            async with pool.acquire() as conn:
                await conn.execute(
                    "UPDATE agents SET status = 'offline', last_seen = now() WHERE id = $1",
                    agent_id,
                )
