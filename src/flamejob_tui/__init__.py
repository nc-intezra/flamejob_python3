"""``flamejob-tui``: a live terminal dashboard. Port of the ``flamejob-tui`` crate on
Textual: same panels, colours and keys."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import ClassVar

import httpx
from rich.table import Table
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import DataTable, Static

from flamejob_api.agent import AgentInfo
from flamejob_api.schemas import DeviceView, JobView, TaskView
from flamejob_client import ApiError, Client, load_token
from flamejob_core import Capability, JobState, roles_have

BG, PANEL, INK, DIM = "#18191e", "#21232a", "#cdd2dc", "#787e8c"
ACCENT, GOOD, WARN, BAD, BUSY = "#61afef", "#98c379", "#e5c07b", "#e06c75", "#e0a35e"
SEL, TRACK = "#2d3240", "#373a44"

_FINISHED = {JobState.COMPLETED, JobState.EXHAUSTED, JobState.CANCELLED, JobState.ERROR}
_COLOURS = {
    "running": GOOD, "completed": GOOD, "done": GOOD,
    "queued": DIM, "assigned": DIM, "pending": DIM,
    "paused": WARN, "exhausted": WARN,
    "cancelled": BAD, "failed": BAD, "error": BAD,
}


# ---- formatting ----


def fmt_speed(h: int) -> str:
    if h <= 0:
        return "—"
    for size, unit in ((1e9, "GH/s"), (1e6, "MH/s"), (1e3, "kH/s")):
        if h >= size:
            return f"{h / size:.1f} {unit}"
    return f"{h} H/s"


def short_num(n: int) -> str:
    for size, unit, digits in ((1e12, "T", 1), (1e9, "G", 1), (1e6, "M", 0), (1e3, "k", 0)):
        if n >= size:
            return f"{n / size:.{digits}f}{unit}"
    return str(n)


def fmt_eta(eta: datetime | None, now: datetime) -> str:
    if eta is None:
        return "—"
    secs = int((eta - now).total_seconds())
    if secs <= 0:
        return "soon"
    if secs >= 3600:
        return f"{secs // 3600}h{secs % 3600 // 60:02}m"
    return f"{secs // 60}m{secs % 60:02}s"


def state_label(state: str) -> Text:
    if state in ("running", "completed", "done"):
        dot = "●"
    else:
        dot = "○" if state in ("queued", "assigned", "pending") else "◆"
    return Text(f"{dot} {state}", style=_COLOURS.get(state, INK))


def progress_bar(p: float, width: int, state: str) -> Text:
    p = min(max(p, 0.0), 1.0)
    filled = int(p * width + 0.5)
    return Text.assemble(
        ("█" * filled, _COLOURS.get(state, INK)),
        ("░" * (width - filled), TRACK),
        (f" {p * 100:>3.0f}%", INK),
    )


def _cracked(j: JobView) -> Text:
    done = j.total > 0 and j.cracked >= j.total
    return Text(f"{j.cracked}/{j.total}", style=GOOD if done else ACCENT if j.cracked else DIM)


# ---- data ----


@dataclass
class Snapshot:
    """One poll of the API."""

    jobs: list[JobView] = field(default_factory=list)
    chunks: list[TaskView] = field(default_factory=list)
    devices: list[DeviceView] = field(default_factory=list)
    agents: list[AgentInfo] = field(default_factory=list)
    hidden: int = 0
    error: str | None = None


def fetch(client: Client, selected: int, hide_finished: bool) -> Snapshot:
    """The jobs list is required; a panel the user may not see is just left empty."""
    try:
        every = client.list_jobs()
    except (ApiError, httpx.HTTPError) as exc:
        return Snapshot(error=str(exc) or type(exc).__name__)
    jobs = [j for j in every if not (hide_finished and j.state in _FINISHED)]
    snap = Snapshot(jobs=jobs, hidden=len(every) - len(jobs))
    try:
        if jobs:
            snap.chunks = client.list_job_tasks(jobs[min(selected, len(jobs) - 1)].id)
        snap.devices = client.list_devices()
        snap.agents = client.list_agents()
    except (ApiError, httpx.HTTPError):
        pass
    return snap


# ---- app ----


def _grid(*columns: str) -> Table:
    t = Table(box=None, expand=True, padding=(0, 1, 0, 0), header_style=f"bold {DIM}")
    for c in columns:
        t.add_column(c, no_wrap=True)
    return t


class _RowTable(DataTable[Text]):
    """Highlights the selected row without repainting its coloured cells."""

    def __init__(self, id: str, classes: str | None = None) -> None:
        super().__init__(
            id=id, classes=classes, cursor_type="row", cursor_foreground_priority="renderable"
        )


class Dashboard(App[None]):
    TITLE = "flamejob"
    ENABLE_COMMAND_PALETTE = False
    CSS = f"""
    Screen {{ background: {BG}; color: {INK}; }}
    #header {{ height: 3; border: round {TRACK}; padding: 0 1; }}
    #jobs {{ width: 60%; }}
    #right {{ width: 40%; }}
    #detail {{ height: 44%; }}
    #devices {{ height: 31%; }}
    #agents {{ height: 25%; }}
    .panel {{ border: round {TRACK}; border-title-color: {INK}; border-title-style: bold;
             padding: 0 1; background: {BG}; scrollbar-size-vertical: 1; }}
    DataTable {{ background: {BG}; height: 1fr; }}
    DataTable > .datatable--header {{ background: {BG}; color: {DIM}; text-style: bold; }}
    DataTable > .datatable--cursor {{ background: {SEL}; }}
    DataTable > .datatable--hover {{ background: {BG}; }}
    #footer, #summary, #total {{ height: 1; }}
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("q,escape", "quit"),
        Binding("down,j", "move(1)", priority=True),
        Binding("up,k", "move(-1)", priority=True),
        Binding("r", "refresh_now"),
        Binding("f", "toggle_finished"),
        Binding("p", "job('pause')"),
        Binding("c", "job('cancel')"),
        Binding("C", "clear"),
    ]

    def __init__(self, client: Client, server: str) -> None:
        super().__init__()
        self._client = client
        self._server = server
        self._selected = 0
        self._hide_finished = False
        self._can_submit = False
        self.snap = Snapshot()

    def compose(self) -> ComposeResult:
        yield Static(id="header")
        with Horizontal():
            yield _RowTable(id="jobs", classes="panel")
            with Vertical(id="right"):
                with Vertical(id="detail", classes="panel"):
                    yield Static(id="summary")
                    yield _RowTable(id="chunks")
                    yield Static(id="total")
                with VerticalScroll(id="devices", classes="panel"):
                    yield Static(id="device-rows")
                with VerticalScroll(id="agents", classes="panel"):
                    yield Static(id="agent-rows")
        yield Static(id="footer")

    async def on_mount(self) -> None:
        jobs = self.query_one("#jobs", DataTable)
        jobs.add_columns("JOB", "STATE", "PROGRESS", "SPEED", "ETA", "CRACKED")
        self.query_one("#chunks", DataTable).add_columns(
            "CHUNK", "KEYSPACE", "PROGRESS", "SPEED", "STATE"
        )
        for table in self.query(DataTable):
            table.can_focus = False
        self.run_worker(self._load_identity, thread=True)
        self._poll()
        self.set_interval(1.0, self._poll)

    def _load_identity(self) -> None:
        try:
            roles = self._client.me().roles
        except (ApiError, httpx.HTTPError):
            return
        self._can_submit = roles_have(roles, Capability.SUBMIT_JOBS)
        self.call_from_thread(self._draw)

    def _poll(self) -> None:
        # exclusive: a slow server never piles up requests, and only the newest result
        # is shown.
        self.run_worker(self._poll_once, thread=True, exclusive=True, group="poll")

    def _poll_once(self) -> None:
        snap = fetch(self._client, self._selected, self._hide_finished)
        self.call_from_thread(self._apply, snap)

    def _apply(self, snap: Snapshot) -> None:
        if snap.error is not None and self.snap.jobs:
            snap.jobs, snap.chunks = self.snap.jobs, self.snap.chunks  # keep the last picture
            snap.devices, snap.agents = self.snap.devices, self.snap.agents
        self.snap = snap
        self._selected = min(self._selected, max(len(snap.jobs) - 1, 0))
        self._draw()

    # ---- keys ----

    def action_move(self, step: int) -> None:
        last = max(len(self.snap.jobs) - 1, 0)
        self._selected = min(max(self._selected + step, 0), last)
        self._draw()
        self._poll()

    def action_refresh_now(self) -> None:
        self._poll()

    def action_toggle_finished(self) -> None:
        self._hide_finished = not self._hide_finished
        self._selected = 0
        self._poll()

    def action_job(self, action: str) -> None:
        if self._can_submit and self.snap.jobs:
            job = self.snap.jobs[self._selected]
            self._mutate(lambda: self._client.job_action(job.id, action))

    def action_clear(self) -> None:
        if self._can_submit:
            self._selected = 0
            self._mutate(self._client.clear_finished_jobs)

    def _mutate(self, call: object) -> None:
        def run() -> None:
            try:
                call()  # type: ignore[operator]
            except (ApiError, httpx.HTTPError) as exc:
                self.call_from_thread(self.notify, str(exc), severity="error")
            self.call_from_thread(self._poll)

        self.run_worker(run, thread=True)

    # ---- drawing ----

    def _draw(self) -> None:
        if not self.is_running:
            return
        now = datetime.now(timezone.utc)
        self._draw_header(now)
        self._draw_jobs(now)
        self._draw_detail(now)
        self._draw_devices()
        self._draw_agents()
        keys = [("↑/↓", "select"), ("r", "refresh"),
                ("f", "show finished" if self._hide_finished else "hide finished")]
        if self._can_submit:
            keys += [("p", "pause"), ("c", "cancel"), ("C", "clear results")]
        footer = Text()
        for key, label in [*keys, ("q", "quit")]:
            footer.append(key, f"bold {ACCENT}").append(f" {label}  ", DIM)
        self.query_one("#footer", Static).update(footer)

    def _draw_header(self, now: datetime) -> None:
        count = [j.state for j in self.snap.jobs].count
        row = Table.grid(expand=True)
        row.add_column()
        row.add_column(justify="right")
        left = Text.assemble(
            ("flamejob", f"bold {ACCENT}"),
            ("  queue dashboard", DIM),
            (f"   {count(JobState.RUNNING)} running", GOOD),
            (f"  {count(JobState.QUEUED)} queued", DIM),
        )
        right = (
            Text(self.snap.error, style=BAD, no_wrap=True, overflow="ellipsis")
            if self.snap.error is not None
            else Text.assemble((f"{self._server}  ", DIM), (f"{now:%Y-%m-%d %H:%M:%S} UTC", INK))
        )
        row.add_row(left, right)
        self.query_one("#header", Static).update(row)

    def _draw_jobs(self, now: datetime) -> None:
        table = self.query_one("#jobs", DataTable)
        table.border_title = f"Jobs · {len(self.snap.jobs)}" + (
            f" shown · {self.snap.hidden} finished hidden" if self.snap.hidden else ""
        )
        table.clear()
        for j in self.snap.jobs:
            table.add_row(
                Text(j.name, INK),
                state_label(j.state.value),
                progress_bar(j.progress, 14, j.state.value),
                Text(fmt_speed(j.speed), INK if j.speed > 0 else DIM),
                Text(fmt_eta(j.est_completion, now), WARN if j.est_completion else DIM),
                _cracked(j),
            )
        table.move_cursor(row=self._selected)

    def _draw_detail(self, now: datetime) -> None:
        jobs = self.snap.jobs
        j = jobs[self._selected] if jobs else None
        self.query_one("#detail").border_title = f"Job · {j.name}" if j else "Job"
        summary, total = Text(), Text()
        chunks = self.snap.chunks
        if j is not None:
            eta = fmt_eta(j.est_completion, now)
            summary = Text.assemble(
                state_label(j.state.value),
                (f"   {j.progress * 100:.0f}% ", INK),
                (f"· {fmt_speed(j.speed)} ", DIM),
                (f"· ETA {eta} ", WARN),
                ("· ", DIM), _cracked(j), (" cracked", DIM),
            )
            size = sum(c.keyspace_len for c in chunks)
            done = int(sum(
                c.keyspace_len * (1.0 if c.state.value == "done" else c.progress) for c in chunks
            ))
            if size > 0:
                total = Text.assemble(
                    ("keyspace ", DIM), (f"{short_num(done)} / {short_num(size)} ", INK),
                    (f"· {short_num(size - done)} left ", DIM), (f"· ETA {eta}", f"bold {WARN}"),
                )
            else:
                total = Text.assemble(("ETA ", DIM), (eta, f"bold {WARN}"))
        self.query_one("#summary", Static).update(summary)
        self.query_one("#total", Static).update(total)
        table = self.query_one("#chunks", DataTable)
        table.clear()
        states = [c.state.value for c in chunks]
        for n, c in enumerate(chunks, 1):
            end = c.keyspace_offset + c.keyspace_len
            span = f"{short_num(c.keyspace_offset)}..{short_num(end)}"
            table.add_row(
                Text(f"#{n}", DIM),
                Text(span, INK),
                progress_bar(c.progress, 10, c.state.value),
                Text(fmt_speed(c.speed), INK if c.speed > 0 else DIM),
                state_label(c.state.value),
            )
        active = next((s for s in ("running", "pending") if s in states), None)
        table.move_cursor(row=states.index(active) if active else 0)

    def _draw_devices(self) -> None:
        devices = self.snap.devices
        self.query_one("#devices").border_title = f"Devices · {'live' if devices else 'waiting'}"
        body = self.query_one("#device-rows", Static)
        if not devices:
            note = "no devices sampled yet — telemetry collector starting"
            body.update(Text(note, f"italic {DIM}"))
            return
        t = _grid("DEVICE", "TEMP", "FAN", "UTIL", "P-STATE", "CLOCK", "HASHRATE")
        for d in devices:
            heat = BAD if d.temp >= 85 else WARN if d.temp >= 75 else GOOD
            t.add_row(
                Text(d.name, INK),
                Text(f"{d.temp}°C", heat),
                Text(f"{d.fan}%" if d.fan > 0 else "—", ACCENT),
                progress_bar(d.util / 100, 8, "running"),
                Text(d.pstate, ACCENT),
                Text(f"{d.clock_mhz} MHz" if d.clock_mhz > 0 else "—", INK),
                Text(fmt_speed(d.hashrate), INK),
            )
        body.update(t)

    def _draw_agents(self) -> None:
        agents = self.snap.agents
        usable = sum(a.status in ("online", "busy") for a in agents)
        self.query_one("#agents").border_title = f"Agents · {usable}/{len(agents)} usable"
        body = self.query_one("#agent-rows", Static)
        if not agents:
            body.update(Text("no agents enrolled", f"italic {DIM}"))
            return
        styles = {"online": (GOOD, "bold "), "busy": (BUSY, "bold "),
                  "error": (BAD, "bold underline ")}
        t = _grid("", "AGENT", "STATUS")
        for a in agents:
            colour, weight = styles.get(a.status, (DIM, "italic "))
            t.add_row(Text("●", colour), Text(a.name, weight + colour), Text(a.status, DIM))
        body.update(t)


def main() -> None:
    server = os.environ.get("FJ_SERVER") or "http://localhost:8443"
    with Client(server, token=os.environ.get("FJ_TOKEN") or load_token()) as client:
        Dashboard(client, server).run()
