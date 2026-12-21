"""flamejob-core: pure domain model, state machines, and the Runner protocol."""

from __future__ import annotations

from .diagnose import Diagnosis, diagnose, hashcat_exit_meaning, redact_error
from .errors import FlamejobError, InvalidTransition, RunnerError
from .model import Capability, JobState, Role, TaskState, can_grant_role, roles_have
from .runner import (
    DeviceSpeed,
    RunHandle,
    Runner,
    RunnerTask,
    StatusSink,
    StatusUpdate,
    order_positionals,
)

__all__ = [
    "Capability",
    "DeviceSpeed",
    "Diagnosis",
    "FlamejobError",
    "InvalidTransition",
    "JobState",
    "Role",
    "RunHandle",
    "Runner",
    "RunnerError",
    "RunnerTask",
    "StatusSink",
    "StatusUpdate",
    "TaskState",
    "can_grant_role",
    "diagnose",
    "hashcat_exit_meaning",
    "order_positionals",
    "redact_error",
    "roles_have",
]
