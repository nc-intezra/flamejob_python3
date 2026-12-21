"""Event fan-out for ``GET /events``. Port of the tokio ``broadcast`` channel."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from contextlib import contextmanager

from flamejob_api.schemas import Event

_BUFFER = 256  # per subscriber, as in the Rust server


class EventBus:
    """Best-effort notifications: a slow subscriber loses its oldest events and never
    holds up the publisher. The database stays the source of truth."""

    def __init__(self) -> None:
        self._subs: set[asyncio.Queue[Event]] = set()

    def publish(self, event: Event) -> None:
        for q in self._subs:
            if q.full():
                q.get_nowait()
            q.put_nowait(event)

    @contextmanager
    def subscribe(self) -> Iterator[asyncio.Queue[Event]]:
        q: asyncio.Queue[Event] = asyncio.Queue(maxsize=_BUFFER)
        self._subs.add(q)
        try:
            yield q
        finally:
            self._subs.discard(q)
