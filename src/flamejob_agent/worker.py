"""The task stream: receive chunks, run hashcat, report progress, cracks and telemetry."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import sys
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

import httpx
import websockets
from pydantic import TypeAdapter, ValidationError
from websockets.asyncio.client import ClientConnection

from flamejob_api.agent import (
    AgentError,
    AgentMsg,
    AgentTask,
    Assign,
    Cancel,
    ComputeKeyspace,
    Cracked,
    CrackedItem,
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
from flamejob_core import (
    RunHandle,
    RunnerError,
    RunnerTask,
    StatusSink,
    TaskState,
    order_positionals,
)
from flamejob_runner import LocalRunner
from flamejob_runner.host import host_metric

from . import gpu

_log = logging.getLogger("flamejob.agent")
_SERVER_MSG: TypeAdapter[ServerMsg] = TypeAdapter(ServerMsg)
_OS = {"win32": "windows", "darwin": "macos"}.get(sys.platform, sys.platform)


class AgentRejected(RuntimeError):
    """The server refused this agent; retrying won't help."""


class FileCache:
    """Wordlists and rules, downloaded once into ``cache/{id}``."""

    def __init__(self, http: httpx.AsyncClient, server: str, cert_pem: str, root: Path) -> None:
        self._http = http
        self._server = server
        self._headers = {"x-agent-cert": cert_pem.encode().hex()}
        self._root = root
        self._locks: dict[UUID, asyncio.Lock] = {}

    async def get(self, file_id: UUID) -> str:
        """The local path. A size probe and the first chunk of a job often want the same
        file at once: the second waits for the first's download."""
        dest = self._root / str(file_id)
        async with self._locks.setdefault(file_id, asyncio.Lock()):
            if not dest.exists():
                part = self._root / f"{file_id}.part"
                url = f"{self._server}/agent/files/{file_id}"
                async with self._http.stream("GET", url, headers=self._headers) as r:
                    if not r.is_success:
                        raise RuntimeError(f"download file status: HTTP {r.status_code}")
                    with part.open("wb") as out:
                        async for chunk in r.aiter_bytes(1 << 20):
                            await asyncio.to_thread(out.write, chunk)
                part.replace(dest)
        return str(dest)


@dataclass
class WorkerOptions:
    server: str  # base URL, no trailing slash
    name: str
    hashcat: str
    workload: int
    data_dir: Path
    metrics_interval: float
    fan: gpu.FanConfig | None


class Worker:
    """One agent process: a single slot, running one chunk at a time."""

    def __init__(
        self,
        opts: WorkerOptions,
        cert_pem: str,
        http: httpx.AsyncClient,
        gpus: list[gpu.Gpu],
        connect: Callable[[], Awaitable[ClientConnection]],
    ) -> None:
        self._opts = opts
        self._cert_pem = cert_pem
        self._gpus = gpus
        self._connect = connect
        self._jobs_dir = opts.data_dir / "jobs"
        self._files = FileCache(http, opts.server, cert_pem, opts.data_dir / "cache")
        self._runner = LocalRunner(opts.hashcat, opts.workload, opts.data_dir, 1)
        self._fans = gpu.FanController(gpus, opts.fan) if opts.fan is not None and gpus else None
        self._out: asyncio.Queue[AgentMsg] = asyncio.Queue()
        self._running: dict[UUID, asyncio.Task[None]] = {}
        self._cancelled: set[UUID] = set()

    async def run(self, retry_secs: float = 5.0) -> None:
        """Serve the task stream, reconnecting until rejected or cancelled."""
        try:
            while True:
                try:
                    await self._session()
                    _log.warning("task stream closed; reconnecting in %gs", retry_secs)
                except (OSError, websockets.WebSocketException) as exc:
                    _log.warning("task stream: %s; retrying in %gs", exc, retry_secs)
                await asyncio.sleep(retry_secs)
        finally:
            await self._abandon_tasks()

    async def _session(self) -> None:
        self._out = asyncio.Queue()
        async with contextlib.AsyncExitStack() as stack:
            ws = await self._connect()
            stack.push_async_callback(ws.close)
            hello = Hello(
                name=self._opts.name,
                cert_pem=self._cert_pem,
                os=_OS,
                # Set by the cloud autoscaler on the instances it launches.
                instance_token=os.environ.get("FJ_INSTANCE_TOKEN") or None,
            )
            await ws.send(hello.model_dump_json())
            helpers = [
                asyncio.create_task(self._writer(ws)),
                asyncio.create_task(self._idle_metrics()),
            ]
            try:
                async for raw in ws:
                    try:
                        msg = _SERVER_MSG.validate_json(raw)
                    except ValidationError:
                        continue  # a frame from a newer server
                    await self._handle(msg)
            finally:
                for t in helpers:
                    t.cancel()
                # The server has already handed our chunk to someone else.
                await self._abandon_tasks()

    async def _writer(self, ws: ClientConnection) -> None:
        with contextlib.suppress(websockets.ConnectionClosed):
            while True:
                await ws.send((await self._out.get()).model_dump_json())

    async def _abandon_tasks(self) -> None:
        for t in self._running.values():
            t.cancel()
        await asyncio.gather(*self._running.values(), return_exceptions=True)
        self._running.clear()
        self._cancelled.clear()
        await self._runner.close()

    async def _handle(self, msg: ServerMsg) -> None:
        if isinstance(msg, Welcome):
            _log.info("welcomed by server as agent %s", msg.agent_id)
            self._send(Ready(slots=1))
        elif isinstance(msg, Rejected):
            raise AgentRejected(msg.reason)
        elif isinstance(msg, ComputeKeyspace):
            self._spawn(msg.req_id, self._probe(msg.req_id, msg.task))
        elif isinstance(msg, Assign):
            self._spawn(msg.task.task_id, self._run_task(msg.task))
        elif isinstance(msg, Cancel) and msg.task_id in self._running:
            # Remembered too: hashcat may not have started yet.
            self._cancelled.add(msg.task_id)
            await self._runner.cancel(RunHandle(task_id=msg.task_id))
            _log.info("cancelled task %s", msg.task_id)

    def _send(self, msg: AgentMsg) -> None:
        self._out.put_nowait(msg)

    def _spawn(self, key: UUID, coro: Awaitable[None]) -> None:
        async def run() -> None:
            try:
                await coro
            finally:
                self._running.pop(key, None)
                self._cancelled.discard(key)

        self._running[key] = asyncio.create_task(run())

    # ---- keyspace probes ----

    async def _probe(self, req_id: UUID, task: AgentTask) -> None:
        value, error = 0, None
        try:
            value = await self._runner.keyspace(await self._resolve(task))
        except (RunnerError, httpx.HTTPError, OSError, RuntimeError) as exc:
            error = str(exc) or type(exc).__name__
            _log.warning("keyspace probe failed: %s", error)
        self._send(Keyspace(req_id=req_id, value=value, error=error))

    async def _resolve(self, task: AgentTask) -> RunnerTask:
        """Fetch the task's files and order its positionals."""

        async def path(file_id: UUID | None) -> str | None:
            return await self._files.get(file_id) if file_id is not None else None

        primary, secondary = order_positionals(
            task.attack_mode, await path(task.wordlist), await path(task.wordlist2), task.mask
        )
        if primary is None:
            raise RuntimeError("task has no wordlist or mask")
        return RunnerTask(
            task_id=task.task_id,
            hash_type=task.hash_type,
            attack_mode=task.attack_mode,
            hash_file=str(self._jobs_dir / f"{task.task_id}.hashes"),
            primary=primary,
            secondary=secondary,
            rules=[await self._files.get(r) for r in task.rules],
            keyspace_offset=task.keyspace_offset,
            keyspace_len=task.keyspace_len,
            extra_args=task.extra_args,
        )

    # ---- chunks ----

    async def _run_task(self, task: AgentTask) -> None:
        tid = task.task_id
        hash_file = self._jobs_dir / f"{tid}.hashes"
        outfile = LocalRunner.outfile_path(self._opts.data_dir, tid)
        try:
            state, error = await self._run_chunk(task, hash_file, outfile)
        except (RunnerError, httpx.HTTPError, OSError, RuntimeError) as exc:
            _log.warning("task %s could not start: %s", tid, exc)
            self._send(AgentError(task_id=tid, message=f"start: {exc}"))
            return
        finally:
            # Hashes and plaintext don't belong on a worker's disk.
            for f in (hash_file, outfile):
                with contextlib.suppress(OSError):
                    f.unlink()
        if state is TaskState.DONE:
            error = None
        self._send(TaskDone(task_id=tid, state=state.value, error=error))

    async def _run_chunk(
        self, task: AgentTask, hash_file: Path, outfile: Path
    ) -> tuple[TaskState, str | None]:
        tid = task.task_id
        await asyncio.to_thread(hash_file.write_text, "\n".join(task.hashes) + "\n", "utf-8")
        run = await self._resolve(task)
        if tid in self._cancelled:
            return TaskState.RUNNING, None  # what a killed run reports
        sink: StatusSink = asyncio.Queue()
        handle = await self._runner.start(run, sink)
        _log.info("running task %s [%d +%d]", tid, task.keyspace_offset, task.keyspace_len)
        if tid in self._cancelled:
            await self._runner.cancel(handle)
        state, error, shipped = TaskState.RUNNING, None, 0
        try:
            while (u := await sink.get()) is not None:
                state, error = u.state, u.error or error
                self._send(
                    Progress(
                        task_id=tid,
                        progress=u.progress,
                        speed=u.speed,
                        recovered=u.recovered,
                        state=u.state.value,
                        eta=u.eta,
                        searched=u.searched,
                    )
                )
                shipped = await self._ship_cracks(tid, outfile, shipped, final=False)
                gpus = await gpu.sample(self._gpus)
                on_host = gpu.assign_hashrates(gpus, u.device_speeds, u.speed)
                self._send(Metrics(samples=[host_metric("CPU", on_host), *gpus]))
                overheat = await self._fans.tick(gpus) if self._fans is not None else None
                if overheat is not None:
                    error = f"overheat protection: {overheat}; task stopped"
                    _log.warning("%s", error)
                    self._send(AgentError(task_id=None, message=error))  # flags the agent
                    await self._runner.cancel(handle)
                    state = TaskState.FAILED
                    break
        finally:
            await self._runner.cancel(handle)
            if self._fans is not None:
                await self._fans.release()
        await self._ship_cracks(tid, outfile, shipped, final=True)
        return state, error

    async def _ship_cracks(self, tid: UUID, outfile: Path, offset: int, final: bool) -> int:
        """Report cracks as they appear, not only when the chunk ends. Returns how far
        into the outfile we have read."""
        try:
            data = (await asyncio.to_thread(outfile.read_bytes))[offset:]
        except OSError:
            return offset  # hashcat creates it on the first crack
        if not final:
            data = data[: data.rfind(b"\n") + 1]  # not a line still being written
        items = [
            CrackedItem(hash=h, plain=plain)
            for line in data.decode("utf-8", "replace").split("\n")
            for h, sep, plain in [line.rstrip("\r").rpartition(":")]
            if sep
        ]
        if items:
            self._send(Cracked(task_id=tid, items=items))
        return offset + len(data)

    # ---- telemetry between tasks ----

    async def _idle_metrics(self) -> None:
        """Keeps the dashboard live while nothing runs; a running task reports its own."""
        while True:
            if not self._running:
                gpus = await gpu.sample(self._gpus)
                self._send(Metrics(samples=[host_metric("CPU"), *gpus]))
            await asyncio.sleep(self._opts.metrics_interval)
