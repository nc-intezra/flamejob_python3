"""RunPod driver. Port of ``cloud/runpod.rs``."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import httpx

from .driver import CloudError, Instance, InstanceSpec, InstanceState, RestDriver, items_of, text


def launch_body(spec: InstanceSpec) -> dict[str, Any]:
    return {
        "name": f"{spec.name_prefix}-{uuid4().hex[:8]}",
        "imageName": spec.image,
        "gpuTypeId": spec.gpu,
        "gpuCount": spec.count,
        "cloudType": "COMMUNITY" if spec.interruptible else "SECURE",
        "env": spec.env,
    }


def state_of(status: str) -> InstanceState:
    u = status.upper()
    if "RUN" in u:
        return InstanceState.RUNNING
    if any(w in u for w in ("EXIT", "STOP", "TERMINAT", "DEAD")):
        return InstanceState.STOPPED
    return InstanceState.PENDING


def parse_pod(v: dict[str, Any]) -> Instance | None:
    pod_id = text(v.get("id"))
    if pod_id is None:
        return None
    status = next((v[k] for k in ("desiredStatus", "lastStatus", "status") if k in v), None)
    return Instance(pod_id, state_of(text(status) or "PENDING"), text(v.get("name")))


class RunPodDriver(RestDriver):
    provider = "runpod"

    def __init__(
        self,
        api_key: str,
        base: str = "https://rest.runpod.io",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(api_key, base, transport)

    async def launch(self, spec: InstanceSpec) -> Instance:
        body = await self._call("launch", "POST", "/v2/pods", json=launch_body(spec))
        pod = body.get("pod", body) if isinstance(body, dict) else {}
        inst = parse_pod(pod) if isinstance(pod, dict) else None
        if inst is None:
            raise CloudError(f"runpod launch: no pod id in response: {body}")
        return inst

    async def terminate(self, instance_id: str) -> None:
        await self._delete(instance_id, f"/v2/pods/{instance_id}")

    async def list(self) -> list[Instance]:
        body = await self._call("list", "GET", "/v2/pods")
        return [i for v in items_of(body, "pods", "data") if (i := parse_pod(v)) is not None]
