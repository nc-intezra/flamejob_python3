"""LocalRunner. The end-to-end tests need a working hashcat (any OpenCL device)."""

from __future__ import annotations

import asyncio
import hashlib
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

from flamejob_core import RunnerError, RunnerTask, StatusUpdate, TaskState
from flamejob_runner import LocalRunner
from flamejob_runner.local import exit_outcome, keyspace_args, parse_status

HASHCAT = shutil.which("hashcat") or ""


def _works() -> bool:
    if not HASHCAT:
        return False
    out = subprocess.run([HASHCAT, "-I"], capture_output=True, text=True, check=False).stdout
    return "Backend Device ID" in out


needs_hashcat = pytest.mark.skipif(not _works(), reason="no usable hashcat")


def _task(tmp: Path, plain: str, primary: str, **kw: object) -> RunnerTask:
    hash_file = tmp / "h"
    hash_file.write_text(hashlib.md5(plain.encode()).hexdigest() + "\n")  # noqa: S324
    fields = {"hash_type": 0, "attack_mode": 3, "keyspace_offset": 0, "keyspace_len": 0, **kw}
    return RunnerTask(task_id=uuid.uuid4(), hash_file=str(hash_file), primary=primary, **fields)


async def _run(r: LocalRunner, t: RunnerTask) -> list[StatusUpdate]:
    sink: asyncio.Queue[StatusUpdate | None] = asyncio.Queue()
    await r.start(t, sink)
    out = []
    while (u := await asyncio.wait_for(sink.get(), 60)) is not None:
        out.append(u)
    return out


def test_keyspace_probe_keeps_what_changes_the_size() -> None:
    args = ["-1", "?l?d", "-O", "-w", "4", "--custom-charset2=ab", "-3abc", "--hwmon-disable"]
    assert keyspace_args(args) == ["-1", "?l?d", "-O", "--custom-charset2=ab", "-3abc"]


def test_status_and_exit_parsing() -> None:
    line = (
        '{"status": 5, "restore_point": 130, "progress": [50, 200], "recovered_hashes": [1, 2], '
        '"devices": [{"device_id": 1, "speed": 7}, {"device_id": 2, "speed": 5}]}'
    )
    t = RunnerTask(
        task_id=uuid.uuid4(), hash_type=0, attack_mode=3, hash_file="h", primary="?d",
        keyspace_offset=100, keyspace_len=50,
    )
    u = parse_status(line, t)
    assert u is not None and (u.progress, u.speed, u.recovered) == (0.25, 12, 1)
    assert u.searched == 30 and u.state is TaskState.RUNNING
    assert parse_status("Session..: x", t) is None
    assert exit_outcome(1, "") == (TaskState.DONE, None)
    assert exit_outcome(-9, "")[1] == "hashcat was terminated by signal 9; it printed nothing"
    assert "exit code -2" in (exit_outcome(4294967294, "x")[1] or "")


async def test_missing_binary_is_a_runner_error(tmp_path: Path) -> None:
    r = LocalRunner("/nonexistent/hashcat", 1, tmp_path)
    with pytest.raises(RunnerError, match=r"No such file or directory \(os error 2\)"):
        await r.start(_task(tmp_path, "x", "?d"), asyncio.Queue())


@needs_hashcat
async def test_real_mask_attack_with_custom_charset(tmp_path: Path) -> None:
    r = LocalRunner(HASHCAT, 1, tmp_path)
    t = _task(tmp_path, "ab1", "?1?1?d", extra_args=["-1", "abc"])
    # The Rust probe drops -1, so this job can't even be sized there.
    k = await r.keyspace(t)
    assert k > 0
    updates = await _run(r, t)
    assert updates[-1].state is TaskState.DONE
    out = r.outfile_path(tmp_path, t.task_id).read_text()
    assert out.strip().endswith(":ab1")


@needs_hashcat
async def test_real_chunks_cover_exactly_their_range(tmp_path: Path) -> None:
    words = tmp_path / "words"
    words.write_text("".join(f"word{i}\n" for i in range(1000)))
    r = LocalRunner(HASHCAT, 1, tmp_path)
    t = _task(tmp_path, "word700", str(words), attack_mode=0)
    assert await r.keyspace(t) == 1000
    for off, found in ((0, False), (500, True)):
        chunk = t.model_copy(
            update={"task_id": uuid.uuid4(), "keyspace_offset": off, "keyspace_len": 500}
        )
        updates = await _run(r, chunk)
        assert updates[-1].state is TaskState.DONE and updates[-1].progress == 1.0
        assert r.outfile_path(tmp_path, chunk.task_id).exists() is found


@needs_hashcat
async def test_real_failure_carries_hashcats_words(tmp_path: Path) -> None:
    r = LocalRunner(HASHCAT, 1, tmp_path)
    t = _task(tmp_path, "x", "?d")
    Path(t.hash_file).write_text("not-an-md5\n")
    last = (await _run(r, t))[-1]
    assert last.state is TaskState.FAILED
    assert last.error is not None and "No hashes loaded" in last.error


@needs_hashcat
async def test_cancel_ends_the_stream(tmp_path: Path) -> None:
    r = LocalRunner(HASHCAT, 1, tmp_path)
    t = _task(tmp_path, "~~~~~~~~~", "?a?a?a?a?a?a?a?a?a")
    sink: asyncio.Queue[StatusUpdate | None] = asyncio.Queue()
    handle = await r.start(t, sink)
    await asyncio.sleep(1)
    await r.cancel(handle)
    updates = []
    while (u := await asyncio.wait_for(sink.get(), 10)) is not None:
        updates.append(u)
    assert all(u.state is TaskState.RUNNING for u in updates)


@pytest.mark.postgres
@needs_hashcat
async def test_single_box_server(pg_dsn: str, tmp_path: Path) -> None:
    """No agents: the control plane runs hashcat itself."""
    from live import Live

    async with Live(pg_dsn, tmp_path, runner="local", chunk_size=300) as s:
        s.app.state.cfg.hashcat.binary = HASHCAT
        plains = "\n".join(hashlib.md5(p.encode()).hexdigest() for p in ("az9", "nope"))  # noqa: S324
        hashlist = await s.hashlist(plains.upper())
        job = await s.job("?l?l?d", hashlist)
        view = await s.wait(job, secs=60)
        assert (view["state"], view["cracked"]) == ("exhausted", 1), await s.tasks(job)
        assert (await s.ok("GET", f"/hashlists/{hashlist}/cracked"))[0]["plain"] == "az9"
        # Neither the hashes nor the plaintext stay in the work directory.
        assert list((tmp_path / "jobs").iterdir()) == []
