"""The provider-agnostic cloud driver interface. Port of ``cloud/driver.rs``."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol

import httpx


@dataclass(frozen=True)
class InstanceSpec:
    gpu: str
    count: int
    image: str
    name_prefix: str
    env: dict[str, str]
    interruptible: bool


class InstanceState(Enum):
    PENDING = "pending"
    RUNNING = "running"
    STOPPED = "stopped"


@dataclass(frozen=True)
class Instance:
    id: str
    state: InstanceState
    name: str | None = None

    def is_live(self) -> bool:
        return self.state is not InstanceState.STOPPED


class CloudError(RuntimeError):
    pass


class CloudDriver(Protocol):
    provider: str

    async def launch(self, spec: InstanceSpec) -> Instance: ...
    async def terminate(self, instance_id: str) -> None: ...
    async def list(self) -> list[Instance]: ...
    async def close(self) -> None: ...


class RestDriver:
    """Shared bearer-token REST plumbing."""

    provider = ""

    def __init__(
        self, token: str, base: str, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        self._http = httpx.AsyncClient(
            base_url=base,
            headers={"authorization": f"Bearer {token}"},
            timeout=30,
            transport=transport,
        )

    async def close(self) -> None:
        await self._http.aclose()

    async def _call(self, what: str, method: str, path: str, **kw: Any) -> Any:
        try:
            resp = await self._http.request(method, path, **kw)
        except httpx.HTTPError as exc:
            raise CloudError(f"{self.provider} {what} failed: {exc}") from exc
        try:
            body = resp.json()
        except ValueError:
            body = None
        if not resp.is_success:
            raise CloudError(f"{self.provider} {what} failed: HTTP {resp.status_code}: {body}")
        return body

    async def _delete(self, instance_id: str, path: str) -> None:
        try:
            resp = await self._http.delete(path)
        except httpx.HTTPError as exc:
            raise CloudError(f"{self.provider} terminate {instance_id} failed: {exc}") from exc
        if not resp.is_success and resp.status_code != 404:  # 404 = already gone
            raise CloudError(
                f"{self.provider} terminate {instance_id} failed: "
                f"HTTP {resp.status_code}: {resp.text}"
            )


def items_of(body: Any, *keys: str) -> list[dict[str, Any]]:
    """The instance list, whether bare or under one of ``keys``."""
    if isinstance(body, dict):
        body = next((body[k] for k in keys if isinstance(body.get(k), list)), None)
    return [x for x in body if isinstance(x, dict)] if isinstance(body, list) else []


def text(v: object) -> str | None:
    return v if isinstance(v, str) else None
