"""This machine's CPU, memory and NVIDIA GPUs, sampled for telemetry (NVML + psutil).

Both libraries are optional: without them the device is left out or reads 0.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Callable
from typing import Any, TypeVar

from flamejob_api.agent import AgentMetric

_log = logging.getLogger("flamejob.host")
_MIB = 1_048_576
_T = TypeVar("_T")


def host_metric(name: str, hashrate: int = 0) -> AgentMetric:
    util = used = total = 0
    with contextlib.suppress(ImportError):
        import psutil

        util = int(psutil.cpu_percent(interval=None))
        mem = psutil.virtual_memory()
        used, total = (mem.total - mem.available) // _MIB, mem.total // _MIB
    return AgentMetric(
        name=name, kind="cpu", temp=0, util=util, mem_used=used, mem_total=total, pstate="—",
        power_w=0, fan=0, clock_mhz=0, mem_clock_mhz=0, hashrate=hashrate,
    )


def _or(read: Callable[[], _T], default: _T) -> _T:
    """One NVML reading; boards differ in what they support."""
    try:
        return read()
    except Exception:
        return default


class HostSampler:
    def __init__(self) -> None:
        self._nvml: Any = None
        try:
            import pynvml

            pynvml.nvmlInit()
            self._nvml = pynvml
        except Exception:
            _log.info("NVML unavailable; collecting host metrics only")
        host_metric("prime")  # cpu_percent needs a first call to measure from

    def _gpu(self, index: int) -> AgentMetric:
        n = self._nvml
        h = n.nvmlDeviceGetHandleByIndex(index)
        name = _or(lambda: n.nvmlDeviceGetName(h), f"GPU{index}")
        name = name.decode() if isinstance(name, bytes) else name
        mem = _or(lambda: n.nvmlDeviceGetMemoryInfo(h), None)
        return AgentMetric(
            name=f"GPU{index} {name}",
            kind="gpu",
            temp=_or(lambda: int(n.nvmlDeviceGetTemperature(h, n.NVML_TEMPERATURE_GPU)), 0),
            util=_or(lambda: int(n.nvmlDeviceGetUtilizationRates(h).gpu), 0),
            mem_used=mem.used // _MIB if mem is not None else 0,
            mem_total=mem.total // _MIB if mem is not None else 0,
            pstate=_or(lambda: f"P{n.nvmlDeviceGetPerformanceState(h)}", "—"),
            power_w=_or(lambda: int(n.nvmlDeviceGetPowerUsage(h)) // 1000, 0),
            fan=_or(lambda: int(n.nvmlDeviceGetFanSpeed(h)), 0),
            clock_mhz=_or(lambda: int(n.nvmlDeviceGetClockInfo(h, n.NVML_CLOCK_GRAPHICS)), 0),
            mem_clock_mhz=_or(lambda: int(n.nvmlDeviceGetClockInfo(h, n.NVML_CLOCK_MEM)), 0),
            hashrate=0,
        )

    def _sample(self) -> list[AgentMetric]:
        out: list[AgentMetric] = []
        if self._nvml is not None:
            for i in range(_or(lambda: int(self._nvml.nvmlDeviceGetCount()), 0)):
                with contextlib.suppress(Exception):
                    out.append(self._gpu(i))
        out.append(host_metric("CPU (host)"))
        return out

    async def devices(self) -> list[AgentMetric]:
        return await asyncio.to_thread(self._sample)
