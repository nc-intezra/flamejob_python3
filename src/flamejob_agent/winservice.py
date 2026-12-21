"""Windows only: run the agent as a native service. Port of ``service.rs`` on pywin32."""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

SERVICE_NAME = "flamejob-agent"
_DISPLAY_NAME = "flamejob GPU worker agent"
_DESCRIPTION = (
    "Runs hashcat chunk tasks for a flamejob control plane and reports GPU/host telemetry."
)


def program_data_dir() -> Path:
    return Path(os.environ.get("ProgramData") or r"C:\ProgramData") / "flamejob-agent"


def parse_env_file(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.strip().partition("=")
        key, value = key.strip(), value.strip()
        if not sep or not key or key.startswith("#"):
            continue
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        out[key] = value
    return out


def load_env_file() -> None:
    """Settings from ``agent.env``; real environment variables win."""
    try:
        text = (program_data_dir() / "agent.env").read_text(encoding="utf-8")
    except OSError:
        return
    for key, value in parse_env_file(text).items():
        os.environ.setdefault(key, value)


def render_agent_env(
    server: str = "", name: str = "", claim_token: str = "", hashcat: str = ""
) -> str:
    token = f"FJ_AGENT_CLAIM_TOKEN={claim_token}" if claim_token else "#FJ_AGENT_CLAIM_TOKEN="
    lines = [
        "# flamejob-agent configuration (Windows).",
        r"# Loaded by fj-agent from %ProgramData%\flamejob-agent\agent.env at startup.",
        "# Point at your control plane and set a one-time claim token for the first start.",
        f"FJ_AGENT_SERVER={server or 'http://CONTROL-PLANE-HOST:8443'}",
        f"FJ_AGENT_NAME={name or 'agent-1'}",
        "# Obtain from the control plane: POST /admin/agent-claims (needs ManageAgents).",
        "# Needed only for the first start; after enrollment the client certificate",
        r"# persists under %ProgramData%\flamejob-agent\pki and you can clear this line.",
        token,
        "# hashcat executable on this worker (full path, or just hashcat.exe if on PATH).",
        f"FJ_AGENT_HASHCAT={hashcat or 'hashcat.exe'}",
        "# hashcat workload profile (1-4).",
        "FJ_AGENT_WORKLOAD=3",
        "",
        "# --- GPU fan control -----------------------------------------------------",
        "# Active fan control is Linux-only (it drives nvidia-settings through an Xorg",
        "# server with Coolbits, which Windows has no equivalent for). On Windows the",
        "# agent still reports GPU telemetry via nvidia-smi but leaves fan control to",
        "# the driver / your vendor utility; FJ_AGENT_FAN_CONTROL is ignored here.",
        "",
    ]
    return "\r\n".join(lines)


def write_env(args: Sequence[str]) -> None:
    """``service write-env``, used by the installer. Never clobbers an edited file."""
    fields = {"--server": "server", "--name": "name", "--claim-token": "claim_token",
              "--hashcat": "hashcat"}
    # The MSI passes its answers as KEY=value pairs in CustomActionData.
    msi = {"SERVER": "server", "NAME": "name", "TOKEN": "claim_token", "HASHCAT": "hashcat"}
    values: dict[str, str] = {}
    force = False
    for part in os.environ.get("CustomActionData", "").split("|"):
        key, sep, value = part.partition("=")
        key = key.strip().upper()
        if sep and key in msi:
            values[msi[key]] = value.strip()
        elif sep and key == "FORCE":
            force = value.strip() in ("1", "true", "yes")
    it = iter(args)
    for arg in it:
        if arg == "--force":
            force = True
        elif arg in fields and (value := next(it, "")):
            values[fields[arg]] = value
    path = program_data_dir() / "agent.env"
    if path.exists() and not force:
        print(f"{path} already exists; leaving it unchanged.")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(render_agent_env(**values).encode())
    print(f"Wrote {path}")


def _service_class() -> Any:
    import asyncio
    import threading

    import win32service
    import win32serviceutil

    class AgentService(win32serviceutil.ServiceFramework):  # type: ignore[misc]
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = _DISPLAY_NAME

        def __init__(self, args: Any) -> None:
            super().__init__(args)
            self._stop: Any = None
            self._ready = threading.Event()

        def SvcStop(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self._ready.wait(10)
            if self._stop is not None:
                self._stop()

        def SvcDoRun(self) -> None:
            from .main import build_parser, run_agent

            load_env_file()

            async def serve() -> None:
                loop, task = asyncio.get_running_loop(), asyncio.current_task()
                if task is not None:
                    self._stop = lambda: loop.call_soon_threadsafe(task.cancel)
                self._ready.set()
                try:
                    await run_agent(build_parser().parse_args([]))
                except asyncio.CancelledError:
                    pass

            asyncio.run(serve())

    return AgentService


def _run_service() -> None:
    import logging
    import logging.handlers

    import servicemanager

    logs = program_data_dir() / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    handler = logging.handlers.TimedRotatingFileHandler(
        logs / "agent.log", when="midnight", backupCount=14, encoding="utf-8"
    )
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[handler])
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(_service_class())
    servicemanager.StartServiceCtrlDispatcher()


def _install() -> None:
    import win32service

    command = subprocess.list2cmdline(
        [sys.executable, "-m", "flamejob_agent", "service", "run"]
    )
    scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CREATE_SERVICE)
    svc = win32service.CreateService(
        scm, SERVICE_NAME, _DISPLAY_NAME, win32service.SERVICE_ALL_ACCESS,
        win32service.SERVICE_WIN32_OWN_PROCESS, win32service.SERVICE_AUTO_START,
        win32service.SERVICE_ERROR_NORMAL, command, None, 0, None, None, None,
    )
    win32service.ChangeServiceConfig2(
        svc, win32service.SERVICE_CONFIG_DESCRIPTION, _DESCRIPTION
    )
    win32service.CloseServiceHandle(svc)
    win32service.CloseServiceHandle(scm)
    print(f"Installed service '{SERVICE_NAME}'.\nEdit {program_data_dir()}\\agent.env (server URL "
          "+ one-time claim token), ensure hashcat is\ninstalled, then: fj-agent service start")


def main(args: Sequence[str]) -> None:
    command = args[0] if args else None
    if command == "write-env":
        return write_env(args[1:])
    if command == "run":
        return _run_service()
    if command == "install":
        return _install()
    if command in ("start", "stop", "uninstall"):
        import win32serviceutil

        if command == "start":
            win32serviceutil.StartService(SERVICE_NAME)
        elif command == "stop":
            win32serviceutil.StopService(SERVICE_NAME)
        else:
            win32serviceutil.RemoveService(SERVICE_NAME)
        print(f"{command}: '{SERVICE_NAME}' done.")
        return None
    raise SystemExit(
        "usage: fj-agent service <run|install|uninstall|start|stop|write-env>\n\n"
        "run        entry point used by the installed service\n"
        f"install    register the '{SERVICE_NAME}' service (run as Administrator)\n"
        "uninstall  stop and delete the service\n"
        "start      start the installed service\n"
        "stop       stop the installed service\n"
        r"write-env  write %ProgramData%\flamejob-agent\agent.env (used by the installer)"
    )
