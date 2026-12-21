"""Failed-login throttle (FJ-009; the Rust server has none).

Counts failures only, per client address and login name, so a busy office behind one
address isn't blocked and nobody can lock another person out from elsewhere. A higher
per-address limit slows password spraying. Per process, in memory.
"""

from __future__ import annotations

import time
from collections import deque

WINDOW_SECS = 300.0
MAX_PER_LOGIN = 10
MAX_PER_CLIENT = 100
_MAX_KEYS = 10_000


class LoginThrottle:
    def __init__(self) -> None:
        self._failures: dict[tuple[str, str | None], deque[float]] = {}

    def _recent(self, key: tuple[str, str | None], now: float) -> int:
        q = self._failures.get(key)
        if q is None:
            return 0
        while q and now - q[0] > WINDOW_SECS:
            q.popleft()
        if not q:
            del self._failures[key]
        return len(q)

    def blocked(self, client: str, username: str) -> bool:
        now = time.monotonic()
        return (
            self._recent((client, username.casefold()), now) >= MAX_PER_LOGIN
            or self._recent((client, None), now) >= MAX_PER_CLIENT
        )

    def failed(self, client: str, username: str) -> None:
        now = time.monotonic()
        if len(self._failures) >= _MAX_KEYS:
            for key in list(self._failures):
                self._recent(key, now)
            if len(self._failures) >= _MAX_KEYS:
                self._failures.clear()  # bounded memory matters more than old counts
        for key in ((client, username.casefold()), (client, None)):
            self._failures.setdefault(key, deque(maxlen=MAX_PER_CLIENT)).append(now)

    def succeeded(self, client: str, username: str) -> None:
        self._failures.pop((client, username.casefold()), None)
