"""``fj-agent`` command line. Same flags and environment as the Rust agent."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import os
import signal
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import httpx
import websockets
from websockets.asyncio.client import ClientConnection

from flamejob_core.tls import TlsConfigError, client_context

from . import gpu
from .enroll import EnrollError, enroll
from .worker import AgentRejected, Worker, WorkerOptions

_log = logging.getLogger("flamejob.agent")
_WINDOWS = sys.platform == "win32"


class AgentSetupError(RuntimeError):
    pass


def default_data_dir() -> Path:
    if _WINDOWS:
        from .winservice import program_data_dir

        return program_data_dir()
    return Path("/var/lib/flamejob-agent")


def _flag(value: str) -> bool:
    return value.strip().lower() not in ("", "0", "false", "no", "off", "n", "f")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="fj-agent",
        description="flamejob distributed worker agent",
        epilog="`fj-agent setup-xorg --help` provisions the X server fan control needs (Linux); "
        "`fj-agent service` manages the Windows service.",
    )

    def opt(name: str, env: str, default: Any, help_: str, type_: Callable[[str], Any] = str):  # type: ignore[no-untyped-def]
        value = os.environ.get(env)
        # A string default goes through ``type``, so a bad env value is reported too.
        p.add_argument(
            name, type=type_, default=default if value is None else value, help=f"{help_} [{env}]"
        )

    def flag(name: str, env: str, help_: str) -> None:
        p.add_argument(
            name, action="store_true", default=_flag(os.environ.get(env, "")),
            help=f"{help_} [{env}]",
        )

    opt("--server", "FJ_AGENT_SERVER", "http://127.0.0.1:8099", "control plane base URL")
    opt("--ca-bundle", "FJ_AGENT_CA_BUNDLE", None, "extra CA certificates to trust (PEM)", Path)
    flag("--insecure-tls", "FJ_AGENT_INSECURE_TLS", "skip certificate checks (lab only)")
    opt("--name", "FJ_AGENT_NAME", "agent", "agent name")
    opt("--claim-token", "FJ_AGENT_CLAIM_TOKEN", None, "one-time token, needed on the first run")
    opt("--data-dir", "FJ_AGENT_DATA_DIR", None, "certificate, cache and scratch files", Path)
    opt("--hashcat", "FJ_AGENT_HASHCAT", None, "hashcat binary")
    opt("--workload", "FJ_AGENT_WORKLOAD", 3, "hashcat workload profile, 1-4", int)
    flag("--no-gpu-metrics", "FJ_AGENT_NO_GPU_METRICS", "don't read NVIDIA telemetry")
    flag("--fan-control", "FJ_AGENT_FAN_CONTROL", "manage NVIDIA fans while a task runs")
    opt("--fan-target", "FJ_AGENT_FAN_TARGET", 75, "core temperature to hold (°C)", int)
    opt("--fan-min", "FJ_AGENT_FAN_MIN", 30, "lowest fan speed (percent)", int)
    opt("--fan-max", "FJ_AGENT_FAN_MAX", 100, "highest fan speed (percent)", int)
    opt("--fan-critical", "FJ_AGENT_FAN_CRITICAL", None,
        "stop the task at this temperature (default: just under each GPU's rating)", int)
    opt("--fan-deadband", "FJ_AGENT_FAN_DEADBAND", gpu.FAN_DEADBAND_DEFAULT,
        "leave the fan alone within this many °C of the target", int)
    opt("--fan-down-step", "FJ_AGENT_FAN_DOWN_STEP", gpu.FAN_DOWN_STEP_DEFAULT,
        "largest fan decrease per step (percent)", int)
    opt("--fan-mem-target", "FJ_AGENT_FAN_MEM_TARGET", None,
        "memory temperature target (°C); no sensor is read yet", int)
    opt("--fan-helper", "FJ_AGENT_FAN_HELPER", None,
        'prefix for nvidia-settings, e.g. "sudo -n"')
    opt("--metrics-interval-secs", "FJ_AGENT_METRICS_INTERVAL_SECS", 5,
        "telemetry interval while idle", int)
    return p


def _fix_hint(directory: Path) -> str:
    if _WINDOWS:
        return (
            "grant the account running fj-agent Modify permission on it, e.g. "
            f'`icacls "{directory}" /grant "*S-1-5-18:(OI)(CI)M"` (S-1-5-18 = LocalSystem, the '
            "account the installed service runs as)"
        )
    return (
        "chown it to the user running fj-agent, e.g. "
        f"`sudo chown -R $(id -un) {directory}`"
    )


def ensure_data_dir(directory: Path) -> None:
    """Create the data directory and prove it is writable, so a permission problem shows
    up now and not in the middle of a job."""
    try:
        for sub in ("pki", "jobs", "cache"):
            (directory / sub).mkdir(parents=True, exist_ok=True)
        probe = directory / ".fj-agent-write-probe"
        probe.write_bytes(b"ok")
        probe.unlink()
    except OSError as exc:
        raise AgentSetupError(
            f"the data dir {directory} is not writable by this user ({exc}). Set --data-dir "
            f"(FJ_AGENT_DATA_DIR) to a writable path, or {_fix_hint(directory)}"
        ) from exc


def _fan_config(a: argparse.Namespace) -> gpu.FanConfig | None:
    if not a.fan_control:
        return None
    if _WINDOWS:
        _log.warning(
            "--fan-control is not supported on this platform (it needs nvidia-settings, which "
            "is Xorg-only); fans stay on the driver's automatic control"
        )
        return None
    return gpu.FanConfig(
        target_temp=a.fan_target,
        min_fan=a.fan_min,
        max_fan=a.fan_max,
        critical_override=a.fan_critical,
        deadband=a.fan_deadband,
        down_step=a.fan_down_step,
        mem_target=a.fan_mem_target,
        helper=tuple((a.fan_helper or "").split()),
    )


async def run_agent(a: argparse.Namespace) -> None:
    """Enroll if needed, then serve tasks until cancelled."""
    data_dir = Path(os.path.abspath(a.data_dir or default_data_dir()))  # noqa: ASYNC240
    ensure_data_dir(data_dir)
    server = a.server.rstrip("/")
    tls = client_context(a.ca_bundle, a.insecure_tls)
    timeout = httpx.Timeout(30, read=300)
    async with httpx.AsyncClient(verify=tls, timeout=timeout, follow_redirects=True) as http:
        cert = data_dir / "pki" / "agent.pem"
        if not cert.exists():
            await enroll(http, server, a.name, a.claim_token, data_dir / "pki")
        gpus = [] if a.no_gpu_metrics else await gpu.detect()
        if gpus:
            _log.info("NVIDIA telemetry for %d GPU(s); fan control %s", len(gpus),
                      "on" if a.fan_control else "off")
        else:
            _log.info("no NVIDIA GPUs detected (or nvidia-smi unavailable); CPU metrics only")

        url = "ws" + server.removeprefix("http") + "/agent/stream"

        async def connect() -> ClientConnection:
            _log.info("connecting to %s", url)
            return await websockets.connect(
                url,
                ssl=tls if url.startswith("wss:") else None,
                proxy=None,
                max_size=None,  # a chunk carries the whole hashlist
                ping_interval=30,
                ping_timeout=120,
            )

        opts = WorkerOptions(
            server=server,
            name=a.name,
            hashcat=a.hashcat or ("hashcat.exe" if _WINDOWS else "/usr/bin/hashcat"),
            workload=a.workload,
            data_dir=data_dir,
            metrics_interval=max(a.metrics_interval_secs, 1),
            fan=_fan_config(a),
        )
        await Worker(opts, cert.read_text(), http, gpus, connect).run()


def init_logging() -> None:
    level = os.environ.get("FJ_LOG", "info").split(",")[0].strip().upper()
    names = {"WARN": "WARNING", "TRACE": "DEBUG"}
    logging.basicConfig(
        level=getattr(logging, names.get(level, level), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    for noisy in ("httpx", "httpcore", "websockets"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


async def _until_signalled(a: argparse.Namespace) -> None:
    task = asyncio.current_task()
    assert task is not None  # noqa: S101  always inside asyncio.run
    if not _WINDOWS:
        # Stop hashcat and release the fans on `systemctl stop`.
        asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, task.cancel)
    with contextlib.suppress(asyncio.CancelledError):
        await run_agent(a)


def main(argv: Sequence[str] | None = None) -> None:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["setup-xorg"] and not _WINDOWS:
        from .xorg import main as setup_xorg

        return setup_xorg(args[1:])
    if _WINDOWS:
        from . import winservice

        if args[:1] == ["service"]:
            return winservice.main(args[1:])
        winservice.load_env_file()
    init_logging()
    parsed = build_parser().parse_args(args)
    try:
        asyncio.run(_until_signalled(parsed))
    except (AgentSetupError, AgentRejected, EnrollError, TlsConfigError) as exc:
        raise SystemExit(f"fj-agent: {exc}") from exc
    except KeyboardInterrupt:
        pass
