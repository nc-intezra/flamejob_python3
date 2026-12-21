"""Nebius driver. Port of ``cloud/nebius.rs``."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import httpx

from .driver import CloudError, Instance, InstanceSpec, InstanceState, RestDriver, items_of, text

_PATH = "/compute/v1/instances"


def _required(options: dict[str, str], key: str) -> str:
    value = options.get(key)
    if not value:
        raise CloudError(f"nebius pool requires option '{key}'")
    return value


def state_of(status: str) -> InstanceState:
    u = status.upper()
    if "RUNNING" in u:
        return InstanceState.RUNNING
    if any(w in u for w in ("STOP", "DELET", "CRASH", "ERROR", "TERMINAT")):
        return InstanceState.STOPPED
    return InstanceState.PENDING


def created_id(body: Any) -> str | None:
    if not isinstance(body, dict):
        return None
    meta = body.get("metadata")
    meta = meta if isinstance(meta, dict) else {}
    candidates = (
        meta.get("instanceId"), meta.get("resourceId"), body.get("resourceId"), body.get("id")
    )
    return next((c for c in candidates if isinstance(c, str)), None)


def parse_instance(v: dict[str, Any]) -> Instance | None:
    iid = text(v.get("id"))
    if iid is None:
        return None
    status = text(v["status"] if "status" in v else v.get("state"))
    return Instance(iid, state_of(status or "PROVISIONING"), text(v.get("name")))


class NebiusDriver(RestDriver):
    provider = "nebius"

    def __init__(
        self,
        token: str,
        options: dict[str, str],
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._project_id = _required(options, "project_id")
        self._subnet_id = _required(options, "subnet_id")
        self._platform = options.get("platform", "")
        super().__init__(token, options.get("base", "https://api.nebius.com"), transport)

    def create_body(self, spec: InstanceSpec) -> dict[str, Any]:
        resources = {"preset": spec.gpu}
        if self._platform:
            resources["platform"] = self._platform
        return {
            "parentId": self._project_id,
            "name": f"{spec.name_prefix}-{uuid4().hex[:8]}",
            "resources": resources,
            "bootDisk": {"imageId": spec.image},
            "networkInterfaces": [{"subnetId": self._subnet_id}],
            "preemptible": spec.interruptible,
            "metadata": spec.env,
        }

    async def launch(self, spec: InstanceSpec) -> Instance:
        body = await self._call("launch", "POST", _PATH, json=self.create_body(spec))
        iid = created_id(body)
        if iid is None:
            raise CloudError(f"nebius launch: no instance id in response: {body}")
        return Instance(iid, InstanceState.PENDING)

    async def terminate(self, instance_id: str) -> None:
        await self._delete(instance_id, f"{_PATH}/{instance_id}")

    async def list(self) -> list[Instance]:
        body = await self._call("list", "GET", _PATH, params={"parentId": self._project_id})
        found = (parse_instance(v) for v in items_of(body, "items", "instances"))
        return [i for i in found if i is not None]
