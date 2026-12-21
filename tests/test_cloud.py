"""Cloud autoscaling: arithmetic, provider drivers, and what it may terminate."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import asyncpg
import httpx
import pytest

from flamejob_server.cloud.driver import CloudError, Instance, InstanceSpec, InstanceState
from flamejob_server.cloud.nebius import NebiusDriver
from flamejob_server.cloud.plan import (
    UNCAPPED,
    PoolDemand,
    ScalingPlan,
    job_burst_instances,
    plan_scaling,
    spend_cap_instances,
)
from flamejob_server.cloud.runpod import RunPodDriver
from flamejob_server.cloud.scaler import Autoscaler
from flamejob_server.config import CloudCfg, CloudPoolCfg, Config
from flamejob_server.hub import AgentHub

RUNNING, STOPPED = InstanceState.RUNNING, InstanceState.STOPPED


@pytest.mark.parametrize(
    ("demand", "plan"),
    [
        (PoolDemand(5, 0, 0, 0, 3), ScalingPlan(launch=3)),
        (PoolDemand(0, 0, 0, 1, 3), ScalingPlan(launch=1)),
        (PoolDemand(0, 2, 2, 0, 3), ScalingPlan(terminate=2)),
        (PoolDemand(0, 2, 2, 1, 3), ScalingPlan(terminate=1)),
        (PoolDemand(1, 1, 2, 0, 3), ScalingPlan()),
        (PoolDemand(9, 0, 5, 0, 3), ScalingPlan(terminate=2)),
    ],
)
def test_plan(demand: PoolDemand, plan: ScalingPlan) -> None:
    assert plan_scaling(demand) == plan


def test_burst_caps() -> None:
    assert job_burst_instances(10, 2, 99, 99, False) == 8
    assert job_burst_instances(10, 0, 3, 99, False) == 3
    assert job_burst_instances(10, 0, 99, 1, False) == 1
    assert job_burst_instances(10, 0, 99, 99, True) == 0  # sensitive
    assert spend_cap_instances(10, 2.0, 3600) == 5
    assert spend_cap_instances(0, 2.0, 3600) == 0
    assert spend_cap_instances(float("nan"), 2.0, 3600) == 0
    assert spend_cap_instances(1, 0, 3600) == UNCAPPED


SPEC = InstanceSpec("RTX 4090", 2, "img", "fj-p", {"A": "b"}, True)


async def test_runpod_requests() -> None:
    seen: list[tuple[str, str, Any]] = []

    def handle(req: httpx.Request) -> httpx.Response:
        assert req.headers["authorization"] == "Bearer k"
        seen.append((req.method, req.url.path, json.loads(req.content) if req.content else None))
        if req.method == "POST":
            return httpx.Response(200, json={"pod": {"id": "p1", "desiredStatus": "RUNNING"}})
        if req.method == "DELETE":
            return httpx.Response(404 if req.url.path.endswith("gone") else 500)
        pods = [{"id": "a", "name": "n", "desiredStatus": "EXITED"}, {"id": "b"}, {"x": 1}]
        return httpx.Response(200, json={"pods": pods})

    d = RunPodDriver("k", transport=httpx.MockTransport(handle))
    assert await d.launch(SPEC) == Instance("p1", RUNNING)
    body = seen[0][2]
    assert body["gpuCount"] == 2 and body["cloudType"] == "COMMUNITY" and body["env"] == {"A": "b"}
    assert body["name"].startswith("fj-p-")
    assert [i.state for i in await d.list()] == [STOPPED, InstanceState.PENDING]
    await d.terminate("gone")  # already gone is success
    with pytest.raises(CloudError):
        await d.terminate("x")
    await d.close()


async def test_nebius_requests() -> None:
    def handle(req: httpx.Request) -> httpx.Response:
        if req.method == "POST":
            body = json.loads(req.content)
            assert body["parentId"] == "proj" and body["networkInterfaces"] == [{"subnetId": "sub"}]
            return httpx.Response(200, json={"metadata": {"instanceId": "i1"}})
        assert req.url.params["parentId"] == "proj"
        return httpx.Response(200, json={"items": [{"id": "i1", "status": "RUNNING"}]})

    options = {"project_id": "proj", "subnet_id": "sub"}
    d = NebiusDriver("k", options, transport=httpx.MockTransport(handle))
    assert (await d.launch(SPEC)).id == "i1"
    assert await d.list() == [Instance("i1", RUNNING)]
    await d.close()
    with pytest.raises(CloudError, match="subnet_id"):
        NebiusDriver("k", {"project_id": "proj"})


class FakeCloud:
    provider = "fake"

    def __init__(self, existing: list[Instance]) -> None:
        self.instances = {i.id: i for i in existing}
        self.terminated: list[str] = []

    async def launch(self, spec: InstanceSpec) -> Instance:
        i = Instance(f"new-{len(self.instances)}", RUNNING, f"{spec.name_prefix}-0123abcd")
        self.instances[i.id] = i
        return i

    async def terminate(self, instance_id: str) -> None:
        self.terminated.append(instance_id)
        del self.instances[instance_id]

    async def list(self) -> list[Instance]:
        return list(self.instances.values())

    async def close(self) -> None: ...


@pytest.mark.postgres
async def test_scale_up_down_and_foreign_instances_are_left_alone(
    pg_dsn: str, tmp_path: Path
) -> None:
    """Rust v2.7.3 adopts every live instance in the account, so scaling down could
    terminate machines flamejob never launched."""
    pool_cfg = CloudPoolCfg(
        name="p", provider="fake", agent_pool="rented", max=2, cooldown_secs=0, min_lifetime_secs=0
    )
    cloud = FakeCloud(
        [
            Instance("prod-db", RUNNING, "production-database"),
            Instance("other-pool", RUNNING, "fj-p-east-0123abcd"),
            Instance("orphan", RUNNING, "fj-p-89abcdef"),  # ours, from a lost database row
        ]
    )
    status: dict[str, Any] = {}
    cfg = Config(cloud=CloudCfg(enabled=True, pools=[pool_cfg]))
    async with asyncpg.create_pool(pg_dsn) as pg:
        scaler = Autoscaler(pg, cfg, AgentHub(), burst := {}, status, {"p": cloud})
        pool_id = await pg.fetchval("INSERT INTO agent_pools (name) VALUES ('rented') RETURNING id")
        await scaler.tick()
        assert status["p"].owned == 1  # only the orphan
        burst[pool_id] = 5
        await scaler.tick()
        assert status["p"].owned == 2 and status["p"].last_action == "scale_up"
        burst.clear()
        pool_cfg.max = 0
        await scaler.tick()
        assert sorted(cloud.instances) == ["other-pool", "prod-db"]
        assert "prod-db" not in cloud.terminated
        kinds = await pg.fetch("SELECT action FROM audit_events ORDER BY id")
        assert [r["action"] for r in kinds] == ["cloud.scale_up", "cloud.scale_down"]
        token = await pg.fetchval("SELECT launch_token FROM cloud_instances")
        assert token
