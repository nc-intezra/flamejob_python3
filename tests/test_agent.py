"""The real agent: against a live control plane with real hashcat, and its pure parts."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sys
from pathlib import Path

import pytest

from flamejob_agent import gpu, winservice, xorg
from flamejob_agent.enroll import EnrollError
from flamejob_agent.main import AgentSetupError, build_parser, ensure_data_dir, run_agent
from flamejob_agent.tls import TlsConfigError, client_context
from flamejob_core import DeviceSpeed
from live import Live
from test_local_runner import HASHCAT, needs_hashcat

# ---- end to end ----


def _agent(live: Live, data: Path, token: str | None, hashcat: str) -> asyncio.Task[None]:
    args = ["--server", live.url, "--name", "w1", "--data-dir", str(data), "--hashcat", hashcat,
            "--workload", "1", "--metrics-interval-secs", "1"]
    if token:
        args += ["--claim-token", token]
    return asyncio.create_task(run_agent(build_parser().parse_args(args)))


async def _claim(live: Live) -> str:
    return str((await live.ok("POST", "/admin/agent-claims", json={"name": "w1"}))["claim_token"])


def _md5(*plains: str) -> str:
    return "\n".join(hashlib.md5(p.encode()).hexdigest() for p in plains)  # noqa: S324


@pytest.mark.postgres
@needs_hashcat
async def test_cracks_with_real_hashcat(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path / "server", target_secs=60) as s:
        agent = _agent(s, tmp_path / "agent", await _claim(s), HASHCAT)
        words = await s.file("words", b"alpha\nbravo\npass:word\n")
        rule = await s.file("up.rule", b":\nu\n", kind="rule")
        hashlist = await s.hashlist(_md5("BRAVO", "pass:word", "not-there"))
        body = {
            "name": "dict", "hashlist_id": hashlist, "attack_mode": 0,
            "config": {"wordlist_file_id": words, "rule_file_ids": [rule]},
        }
        job = (await s.ok("POST", "/jobs", json=body))["id"]
        view = await s.wait(job, secs=60)
        assert (view["state"], view["cracked"]) == ("exhausted", 2), await s.tasks(job)
        cracked = await s.ok("GET", f"/hashlists/{hashlist}/cracked")
        # hashcat hex-encodes a password containing its separator.
        assert sorted(c["plain"] for c in cracked) == ["$HEX[706173733a776f7264]", "BRAVO"]

        # A second job on the same list skips what is solved, and a custom charset works.
        await s.ok("POST", f"/hashlists/{hashlist}/hashes", content=_md5("zz9") + "\n")
        mask = await s.job("?1?1?d", hashlist, extra_args=["-1", "yz"])
        assert (await s.wait(mask, secs=60))["cracked"] == 3

        # hashcat refuses --skip/--limit with --increment.
        grow = await s.hashlist(_md5("q", "abc"))
        view = await s.wait(await s.job("?l?l?l", grow, extra_args=["--increment"]), secs=60)
        assert (view["state"], view["cracked"]) == ("completed", 2)

        # Nothing sensitive stays on the worker.
        assert list((tmp_path / "agent" / "jobs").iterdir()) == []
        assert (tmp_path / "agent" / "pki" / "agent.key.pem").stat().st_mode & 0o077 == 0
        names = [d["name"] for d in await s.ok("GET", "/devices")]
        assert "w1/CPU" in names

        agent.cancel()
        await asyncio.gather(agent, return_exceptions=True)
        # The next start reuses its certificate: no token needed.
        agent = _agent(s, tmp_path / "agent", None, HASHCAT)
        await s.wait(await s.job("?d?d"), "exhausted", secs=60)
        assert len(await s.ok("GET", "/agents")) == 1
        agent.cancel()
        await asyncio.gather(agent, return_exceptions=True)


@pytest.mark.postgres
async def test_missing_hashcat_is_diagnosed(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path / "server") as s:
        agent = _agent(s, tmp_path / "agent", await _claim(s), "/nonexistent/hashcat")
        job = await s.job()
        await s.wait(job, "error", secs=30)
        d = await s.ok("GET", f"/jobs/{job}/diagnosis")
        assert "No such file" in d["error"], d
        assert d["diagnoses"][0]["code"] != "unknown"
        agent.cancel()
        await asyncio.gather(agent, return_exceptions=True)


@pytest.mark.postgres
async def test_cancel_kills_the_run(pg_dsn: str, tmp_path: Path) -> None:
    pid = tmp_path / "pid"
    fake = tmp_path / "hashcat"
    fake.write_text(
        f"#!{sys.executable}\nimport os, sys, time\n"
        "if '--keyspace' in sys.argv: print(1000); raise SystemExit\n"
        f"open({str(pid)!r}, 'w').write(str(os.getpid()))\ntime.sleep(600)\n"
    )
    fake.chmod(0o755)
    async with Live(pg_dsn, tmp_path / "server") as s:
        agent = _agent(s, tmp_path / "agent", await _claim(s), str(fake))
        job = await s.job()
        while not pid.exists() or not pid.read_text():
            await asyncio.sleep(0.02)
        await s.ok("POST", f"/jobs/{job}/cancel")
        proc = Path(f"/proc/{pid.read_text()}")
        for _ in range(500):
            if not proc.exists():
                break
            await asyncio.sleep(0.02)
        assert not proc.exists()
        agent.cancel()
        await asyncio.gather(agent, return_exceptions=True)


@pytest.mark.postgres
async def test_enrollment_errors_are_plain(pg_dsn: str, tmp_path: Path) -> None:
    async with Live(pg_dsn, tmp_path / "server") as s:
        with pytest.raises(EnrollError, match="claim-token"):
            await _agent(s, tmp_path / "a", None, "x")
        with pytest.raises(EnrollError, match="invalid or used claim token"):
            await _agent(s, tmp_path / "a", "bogus", "x")


# ---- configuration ----


def test_flags_and_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FJ_AGENT_NAME", "from-env")
    monkeypatch.setenv("FJ_AGENT_FAN_TARGET", "68")
    monkeypatch.setenv("FJ_AGENT_FAN_CONTROL", "true")
    monkeypatch.setenv("FJ_AGENT_INSECURE_TLS", "false")
    a = build_parser().parse_args(["--fan-min", "40"])
    assert (a.name, a.fan_target, a.fan_min, a.fan_control) == ("from-env", 68, 40, True)
    assert not a.insecure_tls and a.workload == 3 and a.fan_critical is None
    assert build_parser().parse_args(["--name", "flag"]).name == "flag"


def test_unusable_paths_are_explained(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("")
    with pytest.raises(AgentSetupError, match="FJ_AGENT_DATA_DIR"):
        ensure_data_dir(blocker)
    with pytest.raises(TlsConfigError, match="no usable CERTIFICATE"):
        client_context(blocker)


# ---- gpu ----


def test_sample_line() -> None:
    m = gpu.parse_sample_line(
        "0, Quadro RTX 8000, 61, 99, 1234, 46080, P2, 245.31, [N/A], 1620, 6500"
    )
    assert m is not None
    assert (m.name, m.temp, m.power_w, m.fan) == ("Quadro RTX 8000[0]", 61, 245, 0)
    assert gpu.parse_sample_line("garbage") is None


def test_hashrates_follow_device_order() -> None:
    line = "{i}, X, 1, 1, 1, 1, P0, 1, 1, 1, 1"

    def rows(n: int) -> list[gpu.AgentMetric]:
        return [m for i in range(n) if (m := gpu.parse_sample_line(line.format(i=i)))]

    speeds = [DeviceSpeed(device_id=2, speed=20), DeviceSpeed(device_id=1, speed=10)]
    two = rows(2)
    assert gpu.assign_hashrates(two, speeds, 30) == 0
    assert [m.hashrate for m in two] == [10, 20]
    one = rows(1)
    assert gpu.assign_hashrates(one, speeds, 30) == 20  # the CPU's share
    assert gpu.assign_hashrates(rows(2), [], 30) == 30
    assert gpu.assign_hashrates([], speeds, 30) == 30


def test_fan_controller() -> None:
    p = gpu.FanPolicy(75, 30, 100, 90, 2, 5, None)
    act, fan, st = gpu.decide_fan(p, gpu.FanState(50), 80)
    assert act is gpu.Act.SET and fan > 50
    assert gpu.decide_fan(p, st, 76)[0] is gpu.Act.HOLD  # dead band
    assert gpu.decide_fan(p, st, 0)[0] is gpu.Act.HOLD  # nonsense reading
    act, fan, hot = gpu.decide_fan(p, st, 91)
    assert (act, fan) == (gpu.Act.CRITICAL, 100)
    assert gpu.decide_fan(p, hot, 85)[0] is gpu.Act.CRITICAL  # latched
    assert gpu.decide_fan(p, hot, 80)[0] is not gpu.Act.CRITICAL
    _, fan, _ = gpu.decide_fan(p, gpu.FanState(90, 70), 60)
    assert fan == 85  # slows down gently


def test_fan_handles_and_ratings() -> None:
    assert gpu.parse_fan_handles("[0] h:0[fan:3]\n[1] h:0[fan:4]") == (3, 4)
    assert gpu.parse_fan_handles("0\n1\n") == (0, 1)
    assert gpu.parse_slowdown_temp("  GPU Slowdown Temp : 91 C\n") == 91
    assert gpu.parse_slowdown_temp("  GPU Shutdown Temp : 96 C\n GPU Slowdown Temp : N/A") == 91
    assert gpu.critical_for(91, 75, None) == 88
    assert gpu.critical_for(0, 75, None) == 92


# ---- setup-xorg, Windows helpers ----


def test_xorg_rendering() -> None:
    gpus = xorg.parse_gpu_pci("0, 00000000:3B:00.0\n1, 00000000:AF:00.0\nx, bad\n")
    assert [g.bus_id for g in gpus] == ["PCI:59:0:0", "PCI:175:0:0"]
    conf = xorg.render_xorg_conf(gpus, 28, "1024x768")
    assert 'Screen 1 "flamejob-screen-1" RightOf "flamejob-screen-0"' in conf
    assert conf.count('"ConnectedMonitor" "DFP-0"') == 2
    assert xorg.pick_display([0, 2], None) == 1 and xorg.pick_display([0], 0) == 0
    dropin = xorg.render_agent_dropin(1, "/run/a", True, True)
    assert 'Environment="FJ_AGENT_FAN_HELPER=sudo -n"' in dropin


def test_windows_env_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ProgramData", str(tmp_path))
    monkeypatch.setenv("CustomActionData", "SERVER=http://a:1|TOKEN=t")
    winservice.write_env(["--name", "box"])
    path = tmp_path / "flamejob-agent" / "agent.env"
    env = winservice.parse_env_file(path.read_text())
    assert env["FJ_AGENT_SERVER"] == "http://a:1" and env["FJ_AGENT_NAME"] == "box"
    assert env["FJ_AGENT_CLAIM_TOKEN"] == "t"
    winservice.write_env(["--name", "other"])
    assert "box" in path.read_text()  # never overwrites an edited file
    winservice.write_env(["--name", "other", "--force"])
    assert "other" in path.read_text()


def test_wire_format_is_the_rust_agents() -> None:
    from uuid import UUID

    from flamejob_api.agent import Ready, TaskDone

    assert json.loads(Ready(slots=1).model_dump_json()) == {"type": "ready", "slots": 1}
    done = TaskDone(task_id=UUID(int=1), state="done")
    assert json.loads(done.model_dump_json())["type"] == "task_done"
