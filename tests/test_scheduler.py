"""The scheduler, driven through a real server by scripted agents.

The first two tests reproduce defects of the Rust v2.7.3 release (verified against its
binary): a job reported ``exhausted`` after its first chunk, and helping a straggler
failing the job.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from pathlib import Path
from typing import Any

import asyncpg
import pytest
import websockets

from flamejob_server import routes_agent
from flamejob_server.config import CloudCfg, CloudPoolCfg
from flamejob_server.scheduler import Scheduler
from live import HASH, Live, MockAgent, enroll, searched

pytestmark = pytest.mark.postgres


async def test_whole_keyspace_is_searched_before_exhausted(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path) as s, MockAgent(s, keyspace=10_000, rate=20_000) as a:
        job = await s.job()
        assert (await s.wait(job))["state"] == "exhausted"
        assert searched([a], 10_000) == (1.0, 1.0)
        assert len(a.runs) > 1


async def test_straggler_is_helped_not_failed(pg_dsn: str, tmp_path: Path) -> None:
    k = 20_000
    async with (
        Live(pg_dsn, tmp_path, target_secs=10) as s,
        MockAgent(s, "slow", k, 400) as slow,
        MockAgent(s, "fast", k, 20_000) as fast,
    ):
        job = await s.job()
        await s.wait(job, "running")
        # Skip the "don't help a chunk that just started" delay.
        await s.pg.execute("UPDATE tasks SET started_at = now() - interval '5 minutes'")
        view = await s.wait(job)
        assert view["state"] == "exhausted", await s.tasks(job)
        covered, work = searched([slow, fast], k)
        assert covered == 1.0 and work < 1.3
        assert any(t["speculative"] for t in await s.tasks(job))
        audit = "SELECT count(*) FROM audit_events WHERE action = 'schedule.reslice'"
        assert await s.pg.fetchval(audit) >= 1


async def test_preempted_chunk_resumes_where_it_stopped(pg_dsn: str, tmp_path: Path) -> None:
    async with (
        Live(pg_dsn, tmp_path, target_secs=10) as s,
        MockAgent(s, keyspace=10_000, rate=10_000) as a,
    ):
        job = await s.job()
        while not a.runs or a.runs[0][1] < 3000:
            await asyncio.sleep(0.01)
        body = {"mode": "requeue", "force": True}
        await s.ok("POST", f"/jobs/{job}/preempt", json=body)
        assert (await s.wait(job, "exhausted"))["state"] == "exhausted"
        covered, work = searched([a], 10_000)
        assert covered == 1.0
        assert work < 1.3, f"the stopped chunk was searched again from its start: {a.runs}"


async def test_rust_agents_never_leave_a_gap(pg_dsn: str, tmp_path: Path) -> None:
    """They report only overall progress, which on several GPUs can run ahead of an
    unfinished piece. Nothing may be skipped on its strength."""
    async with (
        Live(pg_dsn, tmp_path, target_secs=10) as s,
        MockAgent(s, "slow", 6000, 1500, gap_free=False) as slow,
        MockAgent(s, "fast", 6000, 20_000, gap_free=False) as fast,
    ):
        job = await s.job()
        await s.wait(job, "running")
        await s.pg.execute("UPDATE tasks SET started_at = now() - interval '5 minutes'")
        while not slow.runs and not fast.runs:
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.3)
        await s.ok("POST", f"/jobs/{job}/preempt", json={"mode": "requeue", "force": True})
        assert (await s.wait(job, "exhausted"))["state"] == "exhausted"
        # Only runs that finished prove anything about what was searched.
        sizes = {(t["off"], t["len"]) for t in await s.tasks(job) if t["state"] == "done"}
        done = [r for a in (slow, fast) for r in a.runs if tuple(r) in sizes]
        assert searched([_Runs(done)], 6000)[0] == 1.0  # type: ignore[list-item]


class _Runs:
    def __init__(self, runs: list[list[int]]) -> None:
        self.runs = runs


async def test_increment_runs_as_one_unsplit_chunk(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path) as s, MockAgent(s, keyspace=50_000) as a:
        job = await s.job(extra_args=["--increment", "--increment-min=2"])
        assert (await s.wait(job))["state"] == "exhausted"
        assert [t["keyspace_len"] for t in a.tasks] == [0]  # no --skip/--limit


async def test_failed_chunk_records_why_and_is_diagnosed(pg_dsn: str, tmp_path: Path) -> None:
    async with (
        Live(pg_dsn, tmp_path) as s,
        MockAgent(s, "gpu-7", fail=lambda t: "No hashes loaded. (1.2.3)\nToken length exception"),
    ):
        job = await s.job()
        assert (await s.wait(job))["state"] == "error"
        (task,) = await s.tasks(job)
        assert (task["failures"], task["last_error_agent"]) == (3, "gpu-7")
        d = await s.ok("GET", f"/jobs/{job}/diagnosis")
        assert d["error"].startswith("chunk failed after retries (3 attempts); last error:")
        assert "Token length" in d["chunks"][0]["error"]
        assert d["diagnoses"] and d["diagnoses"][0]["fixes"]
        # Clearing the queue keeps the reason.
        await s.ok("POST", "/jobs/clear")
        d = await s.ok("GET", f"/jobs/{job}/diagnosis")
        assert d["archived"] and "Token length" in d["error"]


async def test_failed_jobs_are_never_called_exhausted(pg_dsn: str, tmp_path: Path) -> None:
    """Between a chunk ending and its failure being recorded, a job looks as if it had no
    work left. Rust v2.7.3 mostly takes that for "searched, nothing found"."""
    async with (
        Live(pg_dsn, tmp_path) as s,
        MockAgent(s, "a", slots=2, fail=lambda t: "boom"),
        MockAgent(s, "b", slots=2, fail=lambda t: "boom"),
    ):
        jobs = [await s.job("?d" * (1 + i % 4)) for i in range(20)]
        assert {(await s.wait(j, secs=30))["state"] for j in jobs} == {"error"}


async def test_one_bad_chunk_is_retried(pg_dsn: str, tmp_path: Path) -> None:
    failed: list[str] = []

    def once(task: dict[str, object]) -> str | None:
        if failed:
            return None
        failed.append(str(task["task_id"]))
        return "transient"

    async with Live(pg_dsn, tmp_path) as s, MockAgent(s, keyspace=3000, fail=once) as a:
        job = await s.job()
        assert (await s.wait(job))["state"] == "exhausted"
        assert searched([a], 3000)[0] == 1.0


async def test_agent_loss_hands_its_chunk_to_another(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path) as s:
        dying = MockAgent(s, "dying", 4000, rate=100)
        await dying.__aenter__()
        job = await s.job()
        while not dying.runs:
            await asyncio.sleep(0.01)
        await dying.close()
        async with MockAgent(s, "healthy", 4000) as healthy:
            assert (await s.wait(job))["state"] == "exhausted"
            assert searched([healthy], 4000)[0] == 1.0
        errors = {t["last_error"] for t in await s.tasks(job)}
        assert "agent dying disconnected while running this chunk" in errors


async def test_unsizeable_job_fails_with_the_reason(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path) as s, MockAgent(s, keyspace="Integer overflow detected"):
        job = await s.job()
        await s.wait(job, "error")
        d = await s.ok("GET", f"/jobs/{job}/diagnosis")
        assert "Integer overflow" in d["error"]


async def test_job_waits_for_an_agent(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path) as s:
        job = await s.job()
        await asyncio.sleep(0.3)
        assert (await s.ok("GET", f"/jobs/{job}"))["state"] == "queued"
        async with MockAgent(s):
            await s.wait(job, "exhausted")


async def test_restart_mid_job_does_not_call_it_searched(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path) as s, MockAgent(s, keyspace=20_000, rate=10_000) as a:
        job = await s.job()
        while len(a.runs) < 3:
            await asyncio.sleep(0.01)
    async with Live(pg_dsn, tmp_path) as s, MockAgent(s, "after", 20_000) as b:
        # Chunks finished before the restart are 'done'; the rest was never drawn.
        await s.pg.execute("DELETE FROM tasks WHERE state <> 'done'")
        assert (await s.wait(job))["state"] == "exhausted"
        assert searched([b], 20_000)[0] == 1.0


async def test_all_cracked_completes_and_stops_the_rest(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path) as s, MockAgent(s, keyspace=50_000, rate=5000) as a:
        hashlist = await s.hashlist(HASH.upper())
        job = await s.job(hashlist=hashlist)
        while not a.tasks:
            await asyncio.sleep(0.01)
        # hashcat prints the digest in lower case.
        item = {"hash": HASH, "plain": "password"}
        await a.send(type="cracked", task_id=a.tasks[0]["task_id"], items=[item])
        view = await s.wait(job)
        assert (view["state"], view["cracked"]) == ("completed", 1)
        cracked = await s.ok("GET", f"/hashlists/{hashlist}/cracked")
        assert cracked[0]["plain"] == "password"
        stored = await s.pg.fetchval("SELECT plain FROM hashes WHERE plain IS NOT NULL")
        assert b"password" not in stored


async def test_two_agents_share_one_job(pg_dsn: str, tmp_path: Path) -> None:
    async with (
        Live(pg_dsn, tmp_path) as s,
        MockAgent(s, "a", 20_000, 10_000) as a,
        MockAgent(s, "b", 20_000, 10_000) as b,
    ):
        job = await s.job()
        await s.wait(job, "running")
        for _ in range(100):
            names = (await s.ok("GET", f"/jobs/{job}"))["running_agents"]
            if len(names) == 2:
                break
            await asyncio.sleep(0.01)
        assert sorted(names) == ["a", "b"]
        await s.wait(job, "exhausted")
        assert a.runs and b.runs
        assert searched([a, b], 20_000)[0] == 1.0


async def test_single_fanout_keeps_one_chunk_in_flight(pg_dsn: str, tmp_path: Path) -> None:
    async with (
        Live(pg_dsn, tmp_path) as s,
        MockAgent(s, "a", 10_000, 10_000) as a,
        MockAgent(s, "b", 10_000, 10_000) as b,
    ):
        job = await s.job(fanout="single")
        most = 0
        while (await s.ok("GET", f"/jobs/{job}"))["state"] in ("queued", "assigned", "running"):
            most = max(most, sum(t["state"] == "running" for t in await s.tasks(job)))
        assert most == 1
        assert searched([a, b], 10_000)[0] == 1.0


async def test_sensitive_hashlist_never_reaches_rented_hardware(
    pg_dsn: str, tmp_path: Path
) -> None:
    cloud = CloudCfg(pools=[CloudPoolCfg(name="c", provider="runpod", agent_pool="rented")])
    async with (
        Live(pg_dsn, tmp_path, cloud=cloud) as s,
        MockAgent(s, "rented-1") as rented,
        MockAgent(s, "rented-2", instance_token="tok-2") as correlated,
    ):
        pool = await s.ok("POST", "/admin/pools", json={"name": "rented"})
        await s.ok("POST", f"/admin/pools/{pool['id']}/members", json={"agent_id": rented.id})
        await s.pg.execute(
            "INSERT INTO cloud_instances (instance_id, provider, pool_id, launch_token, state, "
            "agent_id) VALUES ('i-2', 'runpod', 'c', 'tok-2', 'running', $1)",
            uuid.UUID(correlated.id),
        )
        job = await s.job(hashlist=await s.hashlist(sensitive=True))
        await s.wait(job, "running")
        await asyncio.sleep(0.5)
        assert not rented.runs and not correlated.runs
        async with MockAgent(s, "ours") as ours:
            await s.wait(job, "exhausted")
            assert ours.runs and not rented.runs and not correlated.runs


async def test_agent_gone_before_the_welcome_ends_up_offline(
    pg_dsn: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    look_up = routes_agent._agent_for_cert

    async def slowly(*args: Any) -> Any:
        await asyncio.sleep(0.2)
        return await look_up(*args)

    monkeypatch.setattr(routes_agent, "_agent_for_cert", slowly)
    async with Live(pg_dsn, tmp_path) as s:
        _, cert = await enroll(s, "brief")
        ws = await websockets.connect(s.url.replace("http", "ws") + "/agent/stream")
        await ws.send(json.dumps({"type": "hello", "name": "brief", "cert_pem": cert}))
        ws.transport.abort()
        await asyncio.sleep(0.6)
        assert await s.pg.fetchval("SELECT status FROM agents") == "offline"


async def test_paused_chunk_never_shows_a_position_with_gaps(
    pg_dsn: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """hashcat's progress adds up over devices. A paused row holding it, even for a moment,
    would let a resume skip what no device has searched."""
    seen: list[tuple[str, float]] = []
    run = Scheduler._exec

    async def watched(self: Scheduler, sql: str, *args: object) -> str:
        done = await run(self, sql, *args)
        for r in await self._rows("SELECT state::text AS s, progress FROM tasks"):
            if r["s"] == "paused":
                seen.append((r["s"], r["progress"]))
        return done

    monkeypatch.setattr(Scheduler, "_exec", watched)
    async with (
        Live(pg_dsn, tmp_path) as s,
        MockAgent(s, "a", 10_000, 2000, gap_free=False) as a,
    ):
        job = await s.job()
        while not a.runs or a.runs[-1][1] < 200:
            await asyncio.sleep(0.02)
        await s.ok("POST", f"/jobs/{job}/preempt", json={"mode": "requeue", "force": True})
        await s.wait(job, "exhausted", secs=30)
    assert seen and all(p == 0 for _, p in seen)


@pytest.mark.parametrize("left", ["assigned", "preempted"])
async def test_new_leader_picks_up_half_done_transitions(
    pg_dsn: str, tmp_path: Path, left: str
) -> None:
    async with Live(pg_dsn, tmp_path) as s, MockAgent(s, "a", 10_000, 2000) as a:
        job = await s.job()
        while not a.runs:
            await asyncio.sleep(0.02)
    # What a server killed at the wrong moment leaves behind.
    c = await asyncpg.connect(pg_dsn)
    if left == "assigned":
        await c.execute("UPDATE jobs SET state = 'assigned'")
    else:
        await c.execute("UPDATE jobs SET state = 'paused', preempt_state = 'requeued'")
        await c.execute("UPDATE tasks SET state = 'running', progress = 0.7")
    await c.close()
    async with Live(pg_dsn, tmp_path) as s, MockAgent(s, "b", 10_000, 50_000) as b:
        await s.wait(job, "exhausted")
        assert searched([b], 10_000)[0] == 1.0
