"""Runner work unit + status types. Port of ``flamejob-core/src/runner.rs``.

The ``Runner`` trait itself (keyspace/start/pause/resume/cancel/capacity) is an
async Protocol here; the Local/Remote implementations land in Phase 2/4.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Protocol
from uuid import UUID

from pydantic import BaseModel, Field

from .model import TaskState


class RunnerTask(BaseModel):
    task_id: UUID
    hash_type: int
    attack_mode: int
    hash_file: str
    primary: str  # first positional: wordlist path or mask (see order_positionals)
    secondary: str | None = None  # second positional, for -a 1/6/7
    rules: list[str] = Field(default_factory=list)
    keyspace_offset: int
    keyspace_len: int
    extra_args: list[str] = Field(default_factory=list)
    pinned_agent_id: UUID | None = None
    # None = unrestricted; otherwise the chunk may only run on an agent whose id
    # is in this set (pool eligibility). Intersected with pinned_agent_id.
    allowed_agents: list[UUID] | None = None


class DeviceSpeed(BaseModel):
    device_id: int
    speed: int


class StatusUpdate(BaseModel):
    task_id: UUID
    progress: float
    speed: int
    recovered: int
    eta: datetime | None = None
    state: TaskState
    device_speeds: list[DeviceSpeed] = Field(default_factory=list)
    # Keyspace units searched contiguously from the chunk's start, if known.
    searched: int | None = None
    # Why the run failed, when state is FAILED and the cause is known.
    error: str | None = None


# A chunk's status channel. ``None`` marks the end of the stream (the asyncio
# analogue of tokio's sender being dropped).
StatusSink = asyncio.Queue["StatusUpdate | None"]


class RunHandle(BaseModel):
    task_id: UUID


def order_positionals(
    attack_mode: int, dict1: str | None, dict2: str | None, mask: str | None
) -> tuple[str | None, str | None]:
    """Order hashcat's positionals (after the hash file) for an attack mode. The one
    source of truth, shared by the control plane and the agent."""
    if attack_mode == 1:
        return dict1, dict2
    if attack_mode == 3:
        return mask, None
    if attack_mode == 6:
        return dict1, mask
    if attack_mode == 7:
        return mask, dict1
    return dict1, None


class Runner(Protocol):
    async def keyspace(self, task: RunnerTask) -> int: ...
    async def start(self, task: RunnerTask, sink: StatusSink) -> RunHandle: ...
    async def pause(self, handle: RunHandle) -> None: ...
    async def resume(self, handle: RunHandle) -> None: ...
    async def cancel(self, handle: RunHandle) -> None: ...
    async def capacity(self) -> int: ...
