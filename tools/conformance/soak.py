#!/usr/bin/env python3
"""Run jobs while agents come and go, and prove that no candidate was skipped.

    python tools/conformance/soak.py --pg postgres://flamejob@127.0.0.1:5432/postgres --seed 1

A real server and simulated agents. The run kills agents, preempts and pauses jobs, makes
chunks fail or look like stragglers, and restarts the server twice. Every range an agent
searched is recorded, so a job reported ``exhausted`` with ground missing is caught.
``--slow-db 10`` delays each of the scheduler's
database calls by about 10 ms, at random, which brings out ordering mistakes.
Takes two to five minutes. Failed chunks may legitimately end a job in ``error``.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import random
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, ClassVar

os.environ["FLAMEJOB_CONFIG"] = "/nonexistent"  # not the config of an installed server
ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]

import asyncpg  # noqa: E402

from flamejob_db import apply, create_pool  # noqa: E402
from flamejob_server.scheduler import Scheduler  # noqa: E402
from helpers import swap_db  # noqa: E402
from live import Live, MockAgent  # noqa: E402

KEYSPACE = 120_000
JOBS = 12
FINISHED = {"exhausted", "error", "completed", "cancelled"}


class Recorder(MockAgent):
    """Notes what was searched, per hash (each job has its own)."""

    searched: ClassVar[dict[str, list[tuple[int, int]]]] = defaultdict(list)

    async def _run(self, task: dict[str, Any]) -> None:
        before = len(self.runs)
        await super()._run(task)
        self.searched[task["hashes"][0]] += [(at, at + n) for at, n in self.runs[before:]]


def slow_database(ms: float) -> None:
    def delayed(call: Any) -> Any:
        async def run(self: Scheduler, *args: Any) -> Any:
            await asyncio.sleep(random.random() * ms / 1000)
            result = await call(self, *args)
            await asyncio.sleep(random.random() * ms / 1000)
            return result

        return run

    for name in ("_rows", "_exec", "_val"):
        setattr(Scheduler, name, delayed(getattr(Scheduler, name)))


def covered(ranges: list[tuple[int, int]]) -> int:
    total = end = 0
    for a, b in sorted(ranges):
        total += max(0, b - max(a, end))
        end = max(end, b)
    return total


async def disturb(s: Live, rnd: random.Random, agents: list[Recorder], spawn: Any) -> None:
    states = {j["id"]: j["state"] for j in await s.ok("GET", "/jobs")}
    running = [j for j, state in states.items() if state == "running"]
    dice = rnd.random()
    if dice < 0.12 and len(agents) > 1:
        await agents.pop(rnd.randrange(len(agents))).close()
    elif dice < 0.30:
        agents.append(await spawn())
    elif dice < 0.45 and running:
        body = {"mode": "requeue", "force": True}
        await s.http.post(f"/jobs/{rnd.choice(running)}/preempt", json=body)
    elif dice < 0.55:  # every running chunk now looks like a straggler
        await s.pg.execute(
            "UPDATE tasks SET started_at = now() - interval '5 min' WHERE state = 'running'"
        )
    elif dice < 0.60 and running:
        job = rnd.choice(running)
        await s.http.post(f"/jobs/{job}/pause")
        await asyncio.sleep(0.1)
        await s.http.post(f"/jobs/{job}/resume")


async def soak(pg: str, seed: int) -> int:
    rnd = random.Random(seed)
    db = f"flamejob_soak_{seed}"
    admin = await asyncpg.connect(pg)
    await admin.execute(f"DROP DATABASE IF EXISTS {db} WITH (FORCE)")
    await admin.execute(f"CREATE DATABASE {db}")
    dsn = swap_db(pg, db)
    pool = await create_pool(dsn, 2)
    await apply(pool)
    await pool.close()

    jobs: dict[str, str] = {}
    names = iter(range(10_000))
    with tempfile.TemporaryDirectory() as data:
        for phase in range(3):
            async with Live(dsn, data, target_secs=rnd.choice([1, 3])) as s:

                async def spawn(s: Live = s) -> Recorder:
                    agent = Recorder(
                        s, f"g{next(names)}", keyspace=KEYSPACE, slots=1,
                        rate=rnd.choice([3000, 12000, 40000]), gap_free=rnd.random() < 0.7,
                        fail=lambda _task: "injected" if rnd.random() < 0.04 else None,
                    )
                    await agent.__aenter__()
                    return agent

                agents = [await spawn() for _ in range(4)]
                if phase == 0:
                    for i in range(JOBS):
                        digest = f"{i:032x}"
                        jobs[await s.job(hashlist=await s.hashlist(digest))] = digest
                stop, work = time.monotonic() + 25, 0
                while time.monotonic() < stop:
                    await asyncio.sleep(rnd.uniform(0.1, 0.5))
                    if phase < 2:
                        await disturb(s, rnd, agents, spawn)
                    elif all(j["state"] in FINISHED for j in await s.ok("GET", "/jobs")):
                        break
                    elif (now := sum(len(r) for r in Recorder.searched.values())) > work:
                        stop, work = time.monotonic() + 25, now  # until nothing moves
                for agent in agents:
                    await agent.close()
                await asyncio.sleep(0.1)
                states = {j["id"]: j["state"] for j in await s.ok("GET", "/jobs")}
    await admin.execute(f"DROP DATABASE {db} WITH (FORCE)")
    await admin.close()

    problems = 0
    for job, digest in jobs.items():
        share = covered(Recorder.searched[digest]) / KEYSPACE
        if states[job] not in FINISHED or (states[job] == "exhausted" and share < 1):
            problems += 1
            print(f"PROBLEM: job {job} is {states[job]} with {share:.1%} searched")
    work = sum(b - a for r in Recorder.searched.values() for a, b in r) / (KEYSPACE * JOBS)
    print(f"seed {seed}: {dict(Counter(states.values()))}, {problems} problems, "
          f"{work:.2f}x the minimum work")
    return problems


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--pg", required=True, help="a role that may create databases")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--slow-db", type=float, default=0, metavar="MS")
    args = ap.parse_args()
    if args.slow_db:
        slow_database(args.slow_db)
    sys.exit(1 if asyncio.run(soak(args.pg, args.seed)) else 0)
