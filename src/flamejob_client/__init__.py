"""Python client for the flamejob API. Port of the ``flamejob-client`` crate, used by
``fj`` and ``flamejob-tui`` and usable from scripts::

    with Client("https://flamejob:8443", token=load_token()) as c:
        for job in c.list_jobs():
            print(job.name, job.state)
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path
from types import TracebackType
from typing import Any, TypeVar
from urllib.parse import quote
from uuid import UUID

import httpx
from pydantic import BaseModel, TypeAdapter

from flamejob_api.agent import AgentInfo
from flamejob_api.schemas import (
    ClearedJobs,
    CrackedHash,
    DeviceSample,
    DeviceView,
    FileView,
    HashlistCreate,
    HashlistView,
    JobCreate,
    JobView,
    LoginRequest,
    LoginResponse,
    MeResponse,
    TaskView,
)
from flamejob_core.tls import client_context

_M = TypeVar("_M", bound=BaseModel)

__all__ = ["ApiError", "Client", "load_token", "save_token", "token_path"]


class ApiError(RuntimeError):
    """The server refused a request; ``str()`` is its explanation."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status


def token_path() -> Path:
    return Path(os.environ.get("HOME") or Path.home()) / ".config" / "flamejob" / "token"


def load_token() -> str | None:
    try:
        return token_path().read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def save_token(token: str) -> None:
    path = token_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch(mode=0o600)
    path.chmod(0o600)  # it is a live session; the Rust CLI leaves it world-readable
    path.write_text(token, encoding="utf-8")


def _raise_for_status(r: httpx.Response) -> None:
    if r.is_success:
        return
    r.read()
    try:
        detail = r.json()["detail"]
    except (ValueError, KeyError, TypeError):
        detail = r.text[:300] or r.reason_phrase
    raise ApiError(r.status_code, f"{detail} (HTTP {r.status_code})")


class Client:
    def __init__(
        self, base: str, token: str | None = None, transport: httpx.BaseTransport | None = None
    ) -> None:
        headers = {"authorization": f"Bearer {token}"} if token else {}
        self._http = httpx.Client(
            base_url=base.rstrip("/"),
            headers=headers,
            timeout=30,
            verify=client_context(),  # the system's roots; httpx's default is its own list
            transport=transport,
        )

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> Client:
        return self

    def __exit__(
        self, t: type[BaseException] | None, e: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.close()

    def _call(self, method: str, path: str, **kw: Any) -> httpx.Response:
        r = self._http.request(method, path, **kw)
        _raise_for_status(r)
        return r

    def _one(self, model: type[_M], method: str, path: str, body: Any = None, **kw: Any) -> _M:
        if isinstance(body, BaseModel):
            body = body.model_dump(mode="json")
        if body is not None:
            kw["json"] = body
        return model.model_validate_json(self._call(method, path, **kw).content)

    def _many(self, model: type[_M], path: str) -> list[_M]:
        return TypeAdapter(list[model]).validate_json(  # type: ignore[valid-type]
            self._call("GET", path).content
        )

    # ---- identity ----

    def login(self, username: str, password: str) -> LoginResponse:
        body = LoginRequest(username=username, password=password)
        return self._one(LoginResponse, "POST", "/auth/login", body)

    def me(self) -> MeResponse:
        return self._one(MeResponse, "GET", "/auth/me")

    # ---- jobs ----

    def list_jobs(self) -> list[JobView]:
        return self._many(JobView, "/jobs")

    def create_job(self, req: JobCreate) -> JobView:
        return self._one(JobView, "POST", "/jobs", req)

    def get_job(self, job_id: UUID) -> JobView:
        return self._one(JobView, "GET", f"/jobs/{job_id}")

    def job_action(self, job_id: UUID, action: str) -> None:
        """``pause``, ``resume`` or ``cancel``."""
        self._call("POST", f"/jobs/{job_id}/{action}")

    def set_priority(self, job_id: UUID, priority: int) -> None:
        self._call("PATCH", f"/jobs/{job_id}", json={"priority": priority})

    def clear_finished_jobs(self) -> ClearedJobs:
        return self._one(ClearedJobs, "POST", "/jobs/clear")

    def list_job_tasks(self, job_id: UUID) -> list[TaskView]:
        return self._many(TaskView, f"/jobs/{job_id}/tasks")

    # ---- hashlists ----

    def list_hashlists(self) -> list[HashlistView]:
        return self._many(HashlistView, "/hashlists")

    def create_hashlist(self, req: HashlistCreate) -> HashlistView:
        return self._one(HashlistView, "POST", "/hashlists", req)

    def import_hashes(self, hashlist_id: UUID, path: Path) -> HashlistView:
        """Upload a file of hashes, one per line, without loading it into memory."""
        with path.open("rb") as f:
            return self._one(
                HashlistView, "POST", f"/hashlists/{hashlist_id}/hashes", content=f, timeout=None
            )

    def list_cracked(self, hashlist_id: UUID) -> list[CrackedHash]:
        return self._many(CrackedHash, f"/hashlists/{hashlist_id}/cracked")

    # ---- files ----

    def upload_file(self, path: Path, kind: str) -> FileView:
        with path.open("rb") as f:
            return self._one(
                FileView, "POST", "/files", files={"file": (path.name, f)}, data={"kind": kind},
                timeout=None,
            )

    def list_files(self) -> list[FileView]:
        return self._many(FileView, "/files")

    def delete_file(self, file_id: UUID) -> None:
        self._call("DELETE", f"/files/{file_id}")

    # ---- fleet ----

    def list_devices(self) -> list[DeviceView]:
        return self._many(DeviceView, "/devices")

    def device_history(self, name: str) -> list[DeviceSample]:
        return self._many(DeviceSample, f"/devices/{quote(name, safe='')}/history")

    def list_agents(self) -> list[AgentInfo]:
        return self._many(AgentInfo, "/agents")

    # ---- events ----

    def events(self) -> Iterator[dict[str, Any]]:
        """Server-sent events as they arrive, until the server closes the stream."""
        with self._http.stream("GET", "/events", timeout=httpx.Timeout(30, read=None)) as r:
            _raise_for_status(r)
            for line in r.iter_lines():
                if line.startswith("data:"):
                    yield json.loads(line[5:])
