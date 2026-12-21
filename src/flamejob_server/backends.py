"""How the scheduler runs chunks: on the agent fleet, or on this machine.

Port of ``RemoteRunner`` (``agent.rs``) and the server's use of ``LocalRunner``.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID, uuid4

from flamejob_api.agent import AgentTask, Assign
from flamejob_core import RunHandle, RunnerError, RunnerTask, StatusSink, redact_error
from flamejob_runner import LocalRunner

from .hub import AgentHub, KeyspaceProbeFailed

KEYSPACE_TIMEOUT_SECS = 20.0


@dataclass
class JobInputs:
    """What every chunk of a job shares."""

    hash_type: int
    attack_mode: int
    hashes: list[str]
    # Files by id for agents, which download them...
    mask: str | None
    wordlist_id: UUID | None
    wordlist2_id: UUID | None
    rule_ids: list[UUID]
    # ...and by path for this machine, ordered for the attack mode.
    primary: str
    secondary: str | None
    rule_paths: list[str]
    extra_args: list[str]
    hash_file: str = ""
    total_keyspace: int = 0
    # hashcat can't split this attack: one chunk of nominal size 1, run without
    # --skip/--limit. (Rust v2.7.3 splits it anyway and every such job fails.)
    whole: bool = False

    def span(self, length: int) -> int:
        """The length to give hashcat; 0 leaves out ``--skip``/``--limit``."""
        return 0 if self.whole else length


class SizingUnavailable(Exception):
    """A fleet job's keyspace is unknown, so it must not be admitted: "unknown" would
    read as "nothing to search" and the job would end as exhausted without running."""

    def __init__(self, reason: str, *, waiting: bool = False) -> None:
        super().__init__(f"could not size the job: {reason}")
        self.reason = reason
        self.waiting = waiting  # no agent was free to ask; not a failure


class Backend(Protocol):
    remote: bool

    async def keyspace(self, inputs: JobInputs) -> int: ...
    async def start(
        self,
        task_id: UUID,
        inputs: JobInputs,
        offset: int,
        length: int,
        pinned: UUID | None,
        allowed: list[UUID] | None,
        sink: StatusSink,
    ) -> None: ...
    async def cancel(self, task_id: UUID) -> None: ...
    async def capacity(self) -> int: ...
    async def close(self) -> None: ...


class FleetBackend:
    """Dispatch to enrolled agents through the hub."""

    remote = True

    def __init__(self, hub: AgentHub, keyspace_timeout: float = KEYSPACE_TIMEOUT_SECS) -> None:
        self._hub = hub
        self._timeout = keyspace_timeout

    @staticmethod
    def _task(inputs: JobInputs, task_id: UUID, offset: int, length: int) -> AgentTask:
        return AgentTask(
            task_id=task_id,
            hash_type=inputs.hash_type,
            attack_mode=inputs.attack_mode,
            hashes=inputs.hashes,
            mask=inputs.mask,
            wordlist=inputs.wordlist_id,
            wordlist2=inputs.wordlist2_id,
            rules=inputs.rule_ids,
            keyspace_offset=offset,
            keyspace_len=inputs.span(length),
            extra_args=inputs.extra_args,
        )

    async def keyspace(self, inputs: JobInputs) -> int:
        fut = await self._hub.keyspace_probe(self._task(inputs, uuid4(), 0, 0))
        if fut is None:
            raise SizingUnavailable("no agent is free to size the job", waiting=True)
        try:
            value = await asyncio.wait_for(fut, timeout=self._timeout)
        except asyncio.TimeoutError as exc:
            raise SizingUnavailable("the agent did not return a keyspace in time") from exc
        except KeyspaceProbeFailed as exc:
            raise SizingUnavailable(
                f"the agent's keyspace probe failed: {redact_error(str(exc))}"
            ) from exc
        if value <= 0:
            # Pre-v2.7.3 agents answer 0 when their own probe fails.
            raise SizingUnavailable(
                "an agent reported an empty keyspace (its probe failed, or there is "
                "nothing to try)"
            )
        return value

    async def start(
        self,
        task_id: UUID,
        inputs: JobInputs,
        offset: int,
        length: int,
        pinned: UUID | None,
        allowed: list[UUID] | None,
        sink: StatusSink,
    ) -> None:
        assign = Assign(task=self._task(inputs, task_id, offset, length))
        await self._hub.dispatch(assign, pinned, allowed, sink)

    async def cancel(self, task_id: UUID) -> None:
        await self._hub.cancel_task(task_id)

    async def capacity(self) -> int:
        return await self._hub.capacity()

    async def close(self) -> None:
        return None


class LocalBackend:
    """Run hashcat on this machine (single-box mode)."""

    remote = False

    def __init__(self, runner: LocalRunner) -> None:
        self._runner = runner

    @staticmethod
    def _task(inputs: JobInputs, task_id: UUID, offset: int, length: int) -> RunnerTask:
        return RunnerTask(
            task_id=task_id,
            hash_type=inputs.hash_type,
            attack_mode=inputs.attack_mode,
            hash_file=inputs.hash_file,
            primary=inputs.primary,
            secondary=inputs.secondary,
            rules=inputs.rule_paths,
            keyspace_offset=offset,
            keyspace_len=inputs.span(length),
            extra_args=inputs.extra_args,
        )

    async def keyspace(self, inputs: JobInputs) -> int:
        try:
            return await self._runner.keyspace(self._task(inputs, uuid4(), 0, 0))
        except RunnerError:
            return 0  # unknown size: run the whole job as one chunk

    async def start(
        self,
        task_id: UUID,
        inputs: JobInputs,
        offset: int,
        length: int,
        pinned: UUID | None,
        allowed: list[UUID] | None,
        sink: StatusSink,
    ) -> None:
        await self._runner.start(self._task(inputs, task_id, offset, length), sink)

    async def cancel(self, task_id: UUID) -> None:
        await self._runner.cancel(RunHandle(task_id=task_id))

    async def capacity(self) -> int:
        return await self._runner.capacity()

    async def close(self) -> None:
        await self._runner.close()
