from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from flamejob_cli import main as fj
from flamejob_client import Client, token_path
from flamejob_core.tls import client_context
from flamejob_tui import Dashboard, fmt_eta, fmt_speed, short_num
from live import HASH, PASSWORD, Live, MockAgent


@pytest.fixture
def run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> Callable[..., object]:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))

    async def _run(live: Live, *args: str) -> str:
        monkeypatch.setenv("FJ_SERVER", live.url)
        await asyncio.to_thread(fj, list(args))
        return capsys.readouterr().out.strip()

    return _run


@pytest.mark.postgres
async def test_cli_workflow(pg_dsn: str, tmp_path: Path, run: Callable[..., object]) -> None:
    async with Live(pg_dsn, tmp_path / "s") as s:

        async def cli(*args: str) -> str:
            return str(await run(s, *args))  # type: ignore[misc]

        with pytest.raises(SystemExit, match="fj login"):
            await cli("whoami")
        with pytest.raises(SystemExit, match="invalid credentials"):
            await cli("login", "--user", "superadmin", "--password", "no")
        out = await cli("login", "--user", "superadmin", "--password", PASSWORD)
        assert out == "logged in; roles: [Superadmin]"
        assert token_path().stat().st_mode & 0o077 == 0
        assert await cli("whoami") == "superadmin [Superadmin]"

        hashlist = (await cli("hashlist", "create", "--name", "h", "-m", "0")).split()[1]
        hashes = tmp_path / "hashes"
        hashes.write_text(HASH + "\n")
        assert "now has 1 hashes" in await cli("hashlist", "import", hashlist, str(hashes))
        words = tmp_path / "words"
        words.write_text("a\n")
        out = await cli(
            "job", "submit", "--hashlist", hashlist, "--name", "j1", "--wordlist", str(words)
        )
        assert out.startswith("uploaded wordlist") and "\nsubmitted " in out
        job = out.split()[-1]
        assert "Queued" in await cli("job", "ls")
        await cli("job", "prio", job, "7")
        # --json works before and after the command.
        for args in (("--json", "job", "ls"), ("job", "ls", "--json")):
            assert json.loads(await cli(*args))[0]["priority"] == 7
        await cli("job", "pause", job)
        assert json.loads(await cli("job", "show", job))["state"] == "paused"
        file_id = (await cli("file", "ls")).split()[0]
        assert await cli("file", "rm", file_id) == f"deleted {file_id}"
        with pytest.raises(SystemExit, match="neither a known file id"):
            await cli("job", "submit", "--hashlist", hashlist, "--name", "x", "--wordlist", "nope")
        assert await cli("logout") == "logged out"


def test_formats() -> None:
    assert [fmt_speed(n) for n in (0, 999, 1500, 2_500_000, 3_000_000_000)] == [
        "—", "999 H/s", "1.5 kH/s", "2.5 MH/s", "3.0 GH/s"
    ]
    assert [short_num(n) for n in (5, 1500, 25_000_000, 1_500_000_000)] == [
        "5", "2k", "25M", "1.5G"
    ]
    now = datetime.now(timezone.utc)
    assert fmt_eta(now + timedelta(seconds=3725), now) == "1h02m"
    assert (fmt_eta(now, now), fmt_eta(None, now)) == ("soon", "—")


@pytest.mark.postgres
async def test_tui_shows_and_controls_jobs(pg_dsn: str, tmp_path: Path) -> None:
    async with (
        Live(pg_dsn, tmp_path) as s,
        MockAgent(s, "gpu-rig", keyspace=100_000, rate=2000),
    ):
        job = await s.job()
        await s.wait(job, "running")
        token = s.http.headers["authorization"].removeprefix("Bearer ")
        with Client(s.url, token=token) as client:
            app = Dashboard(client, s.url)
            async with app.run_test(size=(150, 40)) as pilot:

                async def until(cond: Callable[[], bool]) -> None:
                    for _ in range(300):
                        if cond():
                            return
                        await pilot.pause(0.02)
                    raise AssertionError(app.snap)

                await until(lambda: bool(app.snap.chunks and app.snap.agents))
                await until(lambda: app._can_submit)
                (tmp_path / "tui.svg").write_text(app.export_screenshot())
                await pilot.press("c")
                assert (await s.wait(job, "cancelled"))["state"] == "cancelled"
                await until(lambda: app.snap.jobs[0].state.value == "cancelled")
                await pilot.press("f")
                await until(lambda: app.snap.hidden == 1 and not app.snap.jobs)
                await pilot.press("f")
                await until(lambda: len(app.snap.jobs) == 1)
                await pilot.press("C")
                await until(lambda: not app.snap.jobs and not app.snap.hidden)


def test_client_uses_the_systems_certificates(monkeypatch: pytest.MonkeyPatch) -> None:
    """httpx's own default ignores a private CA that the machine trusts."""
    used: list[object] = []
    ctx = client_context()
    monkeypatch.setattr("flamejob_client.client_context", lambda: used.append(ctx) or ctx)
    Client("https://localhost:1")
    assert used == [ctx]
