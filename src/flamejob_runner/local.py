"""LocalRunner: hashcat via a direct argv, never a shell. Port of ``flamejob-runner``.

Used by the server's single-box mode and by the agent. Status comes from hashcat's
``--status-json`` lines; the last output lines are kept so a failure can say why.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from collections import deque
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from flamejob_core import (
    DeviceSpeed,
    RunHandle,
    RunnerError,
    RunnerTask,
    StatusSink,
    StatusUpdate,
    TaskState,
    hashcat_exit_meaning,
    redact_error,
)

_log = logging.getLogger("flamejob.runner")

_TAIL_LINES = 25
_TAIL_LINE_MAX = 400
# A line longer than asyncio's 64 KiB default would raise and kill the reader; a
# status line for a many-GPU box, or a pathological mask, can exceed it.
_STREAM_LIMIT = 4 * 1024 * 1024


@dataclass(frozen=True)
class RunnerPaths:
    potfile: Path
    outfile: Path
    restore: Path


def build_args(task: RunnerTask, paths: RunnerPaths, session: str) -> list[str]:
    """hashcat's argv (without the binary) for one chunk."""
    args = ["-m", str(task.hash_type), "-a", str(task.attack_mode), task.hash_file, task.primary]
    if task.secondary is not None:
        args.append(task.secondary)
    for rule in task.rules:
        args += ["-r", rule]
    args += [
        f"--session={session}",
        "--status",
        "--status-json",
        "--status-timer=5",
        f"--potfile-path={paths.potfile}",
        f"--outfile={paths.outfile}",
        "--outfile-format=1,2",
        f"--restore-file-path={paths.restore}",
    ]
    if task.keyspace_len > 0:
        args += [f"--skip={task.keyspace_offset}", f"--limit={task.keyspace_len}"]
    args.append("--quiet")
    args += task.extra_args
    return args


# Accepted tuning options that change what ``--keyspace`` reports (or, for custom
# charsets, whether it works at all). The Rust server drops them from its probe, so a
# job using ``-1`` can never be sized there. True = the option takes a value.
_KEYSPACE_OPTIONS = {
    "-1": True,
    "-2": True,
    "-3": True,
    "-4": True,
    "--custom-charset1": True,
    "--custom-charset2": True,
    "--custom-charset3": True,
    "--custom-charset4": True,
    "-t": True,
    "--markov-threshold": True,
    "--markov-classic": False,
    "--markov-disable": False,
    "-S": False,
    "--slow-candidates": False,
    "-O": False,
    "--optimized-kernel-enable": False,
}


def keyspace_args(extra_args: list[str]) -> list[str]:
    """The subset of a chunk's tuning flags its keyspace probe must share."""
    out: list[str] = []
    i = 0
    while i < len(extra_args):
        arg = extra_args[i]
        i += 1
        name = arg.partition("=")[0] if arg.startswith("--") else arg[:2]
        takes_value = _KEYSPACE_OPTIONS.get(name)
        if takes_value is None:
            continue
        out.append(arg)
        if takes_value and arg == name and i < len(extra_args):
            out.append(extra_args[i])
            i += 1
    return out


def _as_int(v: object) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def parse_status(line: str, task: RunnerTask) -> StatusUpdate | None:
    """One ``--status-json`` line, or None if the line is anything else.

    Always RUNNING: with ``--increment`` hashcat reports each mask length as finished, so
    only its exit says the run is over."""
    if not line.startswith("{"):
        return None
    try:
        s = json.loads(line)
    except ValueError:
        return None
    if not isinstance(s, dict) or not isinstance(s.get("status"), int):
        return None
    progress = 0.0
    p = s.get("progress")
    if isinstance(p, list) and len(p) == 2 and _as_int(p[1]) > 0:
        progress = _as_int(p[0]) / p[1]
    devices = [
        DeviceSpeed(device_id=_as_int(d.get("device_id")), speed=_as_int(d.get("speed")))
        for d in s.get("devices") or []
        if isinstance(d, dict)
    ]
    rec = s.get("recovered_hashes")
    eta: datetime | None = None
    stop = _as_int(s.get("estimated_stop"))
    if stop > 0:
        with contextlib.suppress(OverflowError, OSError, ValueError):
            eta = datetime.fromtimestamp(stop, timezone.utc)
    searched: int | None = None
    restore = s.get("restore_point")
    if task.keyspace_len > 0 and isinstance(restore, int):
        searched = min(max(restore - task.keyspace_offset, 0), task.keyspace_len)
    return StatusUpdate(
        task_id=task.task_id,
        progress=progress,
        speed=sum(d.speed for d in devices),
        recovered=_as_int(rec[0]) if isinstance(rec, list) and rec else 0,
        eta=eta,
        state=TaskState.RUNNING,
        device_speeds=devices,
        searched=searched,
    )


class _OutputTail:
    def __init__(self) -> None:
        self._lines: deque[str] = deque(maxlen=_TAIL_LINES)

    def push(self, line: str) -> None:
        line = line.rstrip()
        if line.strip():
            if len(line) > _TAIL_LINE_MAX:
                line = line[:_TAIL_LINE_MAX] + "…"
            self._lines.append(line)

    def text(self) -> str:
        return "\n".join(self._lines)


def exit_outcome(returncode: int, tail: str) -> tuple[TaskState, str | None]:
    """Judge a finished run. asyncio reports death by signal N as ``-N``."""
    if returncode in (0, 1):
        return TaskState.DONE, None
    if returncode < 0:
        head = f"hashcat was terminated by signal {-returncode}"
    else:
        # Windows reports negative codes as unsigned 32-bit.
        code = returncode - (1 << 32) if returncode >= 1 << 31 else returncode
        head = f"hashcat exited with exit code {code} ({hashcat_exit_meaning(code)})"
    tail = redact_error(tail.strip())
    return TaskState.FAILED, f"{head}:\n{tail}" if tail else f"{head}; it printed nothing"


class LocalRunner:
    """Runs hashcat on this machine, at most ``parallelism`` chunks at once."""

    def __init__(
        self, hashcat_bin: str, workload: int, data_dir: str | Path, parallelism: int = 1
    ) -> None:
        self._bin = hashcat_bin
        self._workload = workload
        # hashcat resolves relative paths against its own directory in some builds.
        self._data_dir = Path(data_dir).absolute()
        self._parallelism = max(parallelism, 1)
        self._children: dict[UUID, asyncio.subprocess.Process] = {}
        self._pumps: set[asyncio.Task[None]] = set()

    @staticmethod
    def outfile_path(data_dir: str | Path, task_id: UUID) -> Path:
        return Path(data_dir).absolute() / "jobs" / f"{task_id}.cracked"

    def _paths_for(self, task_id: UUID) -> RunnerPaths:
        return RunnerPaths(
            # Per run: with a shared potfile hashcat silently skips any hash this machine
            # ever cracked, so it would never be reported for a new hashlist.
            potfile=self._data_dir / "jobs" / f"{task_id}.pot",
            outfile=self.outfile_path(self._data_dir, task_id),
            restore=self._data_dir / "restore" / f"{task_id}.restore",
        )

    async def keyspace(self, task: RunnerTask) -> int:
        args = [
            "--keyspace",
            "-m",
            str(task.hash_type),
            "-a",
            str(task.attack_mode),
            *keyspace_args(task.extra_args),
            task.primary,
        ]
        if task.secondary is not None:
            args.append(task.secondary)
        # hashcat allows one instance per session name, so a probe needs its own to
        # run beside a chunk.
        args.append(f"--session=ks-{task.task_id}")
        try:
            proc = await asyncio.create_subprocess_exec(
                self._bin,
                *args,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as exc:
            raise RunnerError(f"start: {_os_error(exc)}") from exc
        out, err = await proc.communicate()
        text = out.decode("utf-8", "replace")
        value = text.strip()
        if value.isascii() and value.isdigit():
            return int(value)
        tail = _OutputTail()
        for line in [*text.splitlines(), *err.decode("utf-8", "replace").splitlines()]:
            tail.push(line)
        rc = proc.returncode
        _, msg = exit_outcome(255 if rc is None or rc in (0, 1) else rc, tail.text())
        raise RunnerError(f"keyspace probe failed: {msg}")

    async def start(self, task: RunnerTask, sink: StatusSink) -> RunHandle:
        paths = self._paths_for(task.task_id)
        paths.outfile.parent.mkdir(parents=True, exist_ok=True)
        paths.restore.parent.mkdir(parents=True, exist_ok=True)
        args = [f"-w{self._workload}", *build_args(task, paths, str(task.task_id))]
        try:
            proc = await asyncio.create_subprocess_exec(
                self._bin,
                *args,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                limit=_STREAM_LIMIT,
            )
        except OSError as exc:
            raise RunnerError(_os_error(exc)) from exc
        self._children[task.task_id] = proc
        pump = asyncio.create_task(self._pump(task, proc, sink))
        self._pumps.add(pump)
        pump.add_done_callback(self._pumps.discard)
        return RunHandle(task_id=task.task_id)

    async def _pump(
        self, task: RunnerTask, proc: asyncio.subprocess.Process, sink: StatusSink
    ) -> None:
        task_id = task.task_id
        tail = _OutputTail()
        last_progress = 0.0
        assert proc.stdout is not None and proc.stderr is not None  # noqa: S101  both PIPE
        err_reader = asyncio.create_task(_drain(proc.stderr, tail))
        try:
            async for line in _lines(proc.stdout):
                update = parse_status(line, task)
                if update is None:
                    tail.push(line)
                    continue
                last_progress = update.progress
                await sink.put(update)
            rc = await proc.wait()
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(asyncio.shield(err_reader), 2)
            if self._children.pop(task_id, None) is None:
                return  # cancelled: end the stream with no terminal status
            state, error = exit_outcome(rc, tail.text())
            if state is TaskState.FAILED:
                _log.warning("hashcat run failed: task=%s %s", task_id, error)
            await sink.put(
                StatusUpdate(
                    task_id=task_id,
                    progress=1.0 if state is TaskState.DONE else last_progress,
                    speed=0,
                    recovered=0,
                    state=state,
                    error=error,
                )
            )
        finally:
            err_reader.cancel()
            paths = self._paths_for(task_id)
            for leftover in (paths.potfile, paths.restore):
                with contextlib.suppress(OSError):
                    leftover.unlink()
            sink.put_nowait(None)

    async def pause(self, handle: RunHandle) -> None:
        await self.cancel(handle)

    async def resume(self, handle: RunHandle) -> None:
        return None

    async def cancel(self, handle: RunHandle) -> None:
        proc = self._children.pop(handle.task_id, None)
        if proc is not None and proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            await proc.wait()

    async def close(self) -> None:
        """Kill every running chunk (shutdown), so none outlives this process."""
        for task_id in list(self._children):
            await self.cancel(RunHandle(task_id=task_id))

    async def capacity(self) -> int:
        return self._parallelism


def _os_error(exc: OSError) -> str:
    # Rust's io::Error text, which the diagnosis rules match on.
    return f"{exc.strerror or exc} (os error {exc.errno})"


async def _lines(stream: asyncio.StreamReader) -> AsyncIterator[str]:
    while True:
        try:
            raw = await stream.readline()
        except ValueError:  # an over-long line: asyncio dropped it; keep reading
            continue
        if not raw:
            return
        yield raw.decode("utf-8", "replace").rstrip("\r\n")


async def _drain(stream: asyncio.StreamReader, tail: _OutputTail) -> None:
    async for line in _lines(stream):
        tail.push(line)
