"""NVIDIA telemetry (``nvidia-smi``) and fan control (``nvidia-settings``).

Port of ``gpu.rs``. Best effort: without a driver or GPUs everything here is a no-op.
Fan control needs X with Coolbits, so it only exists on Linux (see ``xorg``).
"""

from __future__ import annotations

import asyncio
import logging
import re
import struct
import sys
from dataclasses import dataclass, field, replace
from enum import Enum

from flamejob_api.agent import AgentMetric
from flamejob_core import DeviceSpeed

_log = logging.getLogger("flamejob.agent")

FAN_DEADBAND_DEFAULT = 2
FAN_DOWN_STEP_DEFAULT = 5
_RECOVER_MARGIN = 10  # clear an overheat once this far below critical
_FAST_RISE = 3  # degrees per tick that earn an extra boost
_MIN_DIFF = 10  # critical is at least this far above target
_COMMAND_TIMEOUT = 20.0


@dataclass(frozen=True)
class Gpu:
    index: int
    max_temp: int  # rated slowdown temperature; 0 = unknown
    fans: tuple[int, ...]  # nvidia-settings fan handles


async def _run(*argv: str) -> tuple[int, str, str] | None:
    """(exit code, stdout, stderr); None if it couldn't run or hung."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except OSError:
        return None
    try:
        out, err = await asyncio.wait_for(proc.communicate(), _COMMAND_TIMEOUT)
    except asyncio.TimeoutError:
        # A wedged driver hangs nvidia-smi; don't let it hang the agent.
        proc.kill()
        return None
    return proc.returncode or 0, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


async def _nvidia_smi(*args: str) -> str | None:
    r = await _run("nvidia-smi", *args)
    return r[1] if r is not None and r[0] == 0 else None


# ---- detection and telemetry ----


async def detect() -> list[Gpu]:
    listing = await _nvidia_smi("--query-gpu=index,name", "--format=csv,noheader,nounits")
    gpus = []
    for line in (listing or "").splitlines():
        head = line.split(",", 1)[0].strip()
        if head.isdigit():
            i = int(head)
            gpus.append(Gpu(i, await _slowdown_temp(i), await _detect_fans(i)))
    return gpus


async def _detect_fans(index: int) -> tuple[int, ...]:
    if sys.platform != "win32":
        r = await _run("nvidia-settings", "-q", f"[gpu:{index}]/Fans", "-t")
        if r is not None and r[0] == 0 and (fans := parse_fan_handles(r[1])):
            return fans
    return (index,)


def parse_fan_handles(s: str) -> tuple[int, ...]:
    """``fan:N`` tokens, or failing that any bare integers."""
    found = re.findall(r"fan:([0-9]+)", s) or re.findall(r"[0-9]+", s)
    return tuple(dict.fromkeys(int(n) for n in found))


async def _slowdown_temp(index: int) -> int:
    q = await _nvidia_smi("-i", str(index), "-q", "-d", "TEMPERATURE")
    return parse_slowdown_temp(q or "")


def parse_slowdown_temp(q: str) -> int:
    def read(label: str) -> int | None:
        line = next((x for x in q.splitlines() if label in x), "")
        words = line.split(":")[1].split() if ":" in line else []
        return int(words[0]) if words and re.fullmatch(r"-?[0-9]+", words[0]) else None

    if (t := read("GPU Slowdown Temp")) is not None:
        return t
    if (t := read("GPU Shutdown Temp")) is not None:
        return t - 5
    return read("GPU Max Operating Temp") or 0


async def sample(gpus: list[Gpu]) -> list[AgentMetric]:
    if not gpus:
        return []
    out = await _nvidia_smi(
        "--query-gpu=index,name,temperature.gpu,utilization.gpu,memory.used,memory.total,"
        "pstate,power.draw,fan.speed,clocks.sm,clocks.mem",
        "--format=csv,noheader,nounits",
    )
    return [m for line in (out or "").splitlines() if (m := parse_sample_line(line)) is not None]


def parse_sample_line(line: str) -> AgentMetric | None:
    """One CSV row. Fields a card doesn't support print ``[N/A]`` and read as 0."""
    f = [x.strip() for x in line.split(",")]
    if len(f) < 11:
        return None

    def n(i: int) -> int:
        try:
            return int(float(f[i]))
        except (ValueError, OverflowError):
            return 0

    return AgentMetric(
        name=f"{f[1]}[{int(f[0]) if f[0].isdigit() else 0}]",
        kind="gpu",
        temp=n(2),
        util=n(3),
        mem_used=n(4),
        mem_total=n(5),
        pstate=f[6],
        power_w=n(7),
        fan=n(8),
        clock_mhz=n(9),
        mem_clock_mhz=n(10),
        hashrate=0,
    )


def assign_hashrates(gpus: list[AgentMetric], speeds: list[DeviceSpeed], total: int) -> int:
    """Credit hashcat's per-device speeds to the GPU rows, in device order. Returns what
    is left for the host row (CPU devices, or a total that can't be split)."""
    if not gpus:
        return total
    if not speeds:
        if len(gpus) > 1:
            return total
        gpus[0].hashrate = total
        return 0
    ordered = sorted(speeds, key=lambda d: d.device_id)
    for gpu, s in zip(gpus, ordered, strict=False):
        gpu.hashrate = s.speed
    return sum(s.speed for s in ordered[len(gpus):])


# ---- fan controller ----


@dataclass(frozen=True)
class FanConfig:
    target_temp: int
    min_fan: int
    max_fan: int
    critical_override: int | None  # None: from each GPU's rated slowdown temperature
    deadband: int
    down_step: int
    mem_target: int | None  # inert until a memory sensor is read
    helper: tuple[str, ...] = ()  # e.g. ("sudo", "-n")


@dataclass(frozen=True)
class FanPolicy:
    target_temp: int
    min_fan: int
    max_fan: int
    critical_temp: int
    deadband: int
    down_step: int
    mem_target: int | None


@dataclass(frozen=True)
class FanState:
    last_fan: int
    last_temp: int | None = None
    overheated: bool = False


class Act(Enum):
    SET = "set"
    HOLD = "hold"
    CRITICAL = "critical"  # command max AND stop the task


def critical_for(max_temp: int, target: int, override: int | None) -> int:
    if override is not None:
        return override
    ceiling = max_temp if max_temp > 0 else target + 20
    return min(max(ceiling - 3, target + _MIN_DIFF), max(ceiling, target + _MIN_DIFF))


def _clamp(v: int, lo: int, hi: int) -> int:
    return max(lo, min(v, hi))


def _f32(x: float) -> float:
    return struct.unpack("f", struct.pack("f", x))[0]  # type: ignore[no-any-return]


def _round(x: float) -> int:
    return int(x + 0.5) if x >= 0 else -int(-x + 0.5)  # half away from zero, as in Rust


def decide_fan(
    p: FanPolicy, state: FanState, core: int, mem: int | None = None
) -> tuple[Act, int, FanState]:
    """(action, fan %, next state) for one GPU this tick. Pure.

    Holds the target within a dead band, speeds up at once, slows down gently, and
    latches an overheat until the core has cooled by a margin."""
    if core <= 0 or core > 120:
        return Act.HOLD, 0, state  # a nonsense reading
    over, deadband = core - p.target_temp, p.deadband
    if p.mem_target is not None and mem is not None and mem - p.mem_target > over:
        over, deadband = mem - p.mem_target, p.deadband + 1

    # Overheat judges the core only: memory legitimately runs much hotter.
    latched = state.overheated and core > p.critical_temp - _RECOVER_MARGIN
    if core >= p.critical_temp or latched:
        return Act.CRITICAL, p.max_fan, FanState(p.max_fan, core, True)

    first = state.last_temp is None
    held = replace(state, last_temp=core, overheated=False)
    if not first and abs(over) <= deadband:
        return Act.HOLD, 0, held

    # Single precision, so the curve matches the Rust agent's to the percent.
    gain = _f32((p.max_fan - p.min_fan) / max(p.critical_temp - p.target_temp, 1))
    fan = p.min_fan + _round(_f32(over * gain))
    if state.last_temp is not None:
        rise = core - state.last_temp
        if rise > 0 and over > 0:  # heating: never slow down
            fan = max(fan, state.last_fan)
            if rise >= _FAST_RISE:
                fan = min(fan + 5, p.max_fan)
        elif rise < 0 and over < 0:  # cooling: never speed up
            fan = min(fan, state.last_fan)
    fan = _clamp(fan, p.min_fan, p.max_fan)
    if fan < state.last_fan:
        fan = max(fan, state.last_fan - p.down_step)
    fan = _clamp(fan, p.min_fan, p.max_fan)
    if not first and abs(fan - state.last_fan) <= 1:
        return Act.HOLD, 0, held
    return Act.SET, fan, replace(held, last_fan=fan)


@dataclass
class FanController:
    """Drives every GPU's fans while a task runs."""

    gpus: list[Gpu]
    cfg: FanConfig
    states: dict[int, FanState] = field(default_factory=dict)
    _warned: bool = False

    async def tick(self, samples: list[AgentMetric]) -> str | None:
        """One control step. Returns a description if a GPU is overheating, in which
        case the task must be stopped."""
        overheat: str | None = None
        for g in self.gpus:
            s = next((m for m in samples if m.name.endswith(f"[{g.index}]")), None)
            if s is None:
                continue
            c = self.cfg
            critical = critical_for(g.max_temp, c.target_temp, c.critical_override)
            policy = FanPolicy(
                c.target_temp, c.min_fan, c.max_fan, critical, c.deadband, c.down_step, c.mem_target
            )
            start = FanState(s.fan if s.fan > 0 else c.min_fan)
            action, pct, self.states[g.index] = decide_fan(
                policy, self.states.get(g.index, start), s.temp
            )
            if action is Act.HOLD:
                continue
            if action is Act.CRITICAL and overheat is None:
                overheat = f"GPU {g.index} at {s.temp}°C >= critical {critical}°C"
            args = ["-a", f"[gpu:{g.index}]/GPUFanControlState=1"]
            for fan in g.fans:
                args += ["-a", f"[fan:{fan}]/GPUTargetFanSpeed={pct}"]
            await self._settings(args)
        return overheat

    async def release(self) -> None:
        """Hand the fans back to the driver."""
        self.states.clear()
        for g in self.gpus:
            await self._settings(["-a", f"[gpu:{g.index}]/GPUFanControlState=0"])

    async def _settings(self, args: list[str]) -> None:
        r = await _run(*self.cfg.helper, "nvidia-settings", *args)
        if r is None or r[0] == 0 or self._warned:
            return
        if "permission" in r[2] or "not permitted" in r[2]:
            self._warned = True
            _log.warning(
                'GPU fan control was refused by the driver ("Operation not permitted"). '
                "nvidia-settings must run as root or as the X server's user; run the agent as "
                'root, or set FJ_AGENT_FAN_HELPER (e.g. "sudo -n"). Logged once; fans are left '
                "on the driver's automatic control."
            )
