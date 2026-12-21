"""Prometheus gauges, same names and labels as the Rust exporter.

Each app owns its registry, so tests (and two apps in one process) don't collide.
"""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Gauge, generate_latest

from flamejob_api.schemas import DeviceView

from .version import version


class Metrics:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()

        def gauge(name: str, *labels: str) -> Gauge:
            return Gauge(name, name, labels, registry=self.registry)

        self.build_info = gauge("flamejob_build_info", "version")
        self.jobs = gauge("flamejob_jobs", "state")
        self.tasks_running = gauge("flamejob_tasks_running")
        self.agents_connected = gauge("flamejob_agents_connected")
        self._device = {
            field: gauge(f"flamejob_device_{name}", "device")
            for field, name in (
                ("temp", "temp_celsius"),
                ("util", "util_percent"),
                ("mem_used", "mem_used_mib"),
                ("mem_total", "mem_total_mib"),
                ("power_w", "power_watts"),
                ("fan", "fan_percent"),
                ("clock_mhz", "clock_mhz"),
                ("mem_clock_mhz", "mem_clock_mhz"),
                ("hashrate", "hashrate"),
            )
        }
        self.build_info.labels(version=version()).set(1)

    def record_devices(self, devices: list[DeviceView]) -> None:
        for d in devices:
            for field, g in self._device.items():
                g.labels(device=d.name).set(getattr(d, field))

    def set_jobs(self, by_state: dict[str, int]) -> None:
        # Clear first: the Rust exporter keeps reporting a state's last count after
        # the final job leaves it.
        self.jobs.clear()
        for state, n in by_state.items():
            self.jobs.labels(state=state).set(n)

    def render(self) -> bytes:
        return generate_latest(self.registry)
