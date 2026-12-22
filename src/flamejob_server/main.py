"""``flamejobd``: the control-plane daemon. Port of ``main.rs``."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import sys
from datetime import datetime, timezone

import uvicorn

from flamejob_db import create_pool
from flamejob_db.migrate import MigrationError, apply

from .app import create_app
from .bootstrap import check_secrets, ensure_superadmin
from .config import Config, parse_bind
from .dashboard import render_dashboard
from .listeners import SiteHttps, start_dashboard
from .version import version

_log = logging.getLogger("flamejob")


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        out: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "target": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            out["exception"] = self.formatException(record.exc_info)
        return json.dumps(out)


def init_logging() -> None:
    """JSON lines on stdout. ``FJ_LOG`` sets the level (error, warn, info, debug); a
    Rust-style filter such as ``info,flamejob=debug`` uses its first plain level."""
    names = {"trace": "DEBUG", "debug": "DEBUG", "info": "INFO", "warn": "WARNING",
             "warning": "WARNING", "error": "ERROR", "off": "CRITICAL"}
    spec = os.environ.get("FJ_LOG", "info").lower().split(",")
    level = next((names[p.strip()] for p in spec if p.strip() in names), "INFO")
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(_JsonFormatter())
    logging.basicConfig(level=level, handlers=[handler], force=True)
    for noisy in ("httpx", "httpcore", "websockets", "asyncio", "uvicorn"):
        logging.getLogger(noisy).setLevel(max(logging.WARNING, logging.getLogger().level))


async def _prepare_database(cfg: Config) -> None:
    pool = await create_pool(cfg.database.dsn, 2)
    try:
        applied = await apply(pool)
        if applied:
            _log.info("applied %d migration(s)", len(applied))
        await ensure_superadmin(pool)
    finally:
        await pool.close()


async def serve(cfg: Config) -> None:
    host, port = parse_bind(cfg.server.bind)
    tls = (cfg.server.tls_cert, cfg.server.tls_key)
    if bool(tls[0]) != bool(tls[1]):
        raise SystemExit("flamejobd: [server] tls_cert and tls_key must be set together")
    await _prepare_database(cfg)

    app = create_app(cfg)
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host=host,
            port=port,
            ssl_certfile=tls[0],
            ssl_keyfile=tls[1],
            log_config=None,
            access_log=False,
            # A hashlist or a batch of cracks can be one large frame.
            ws_max_size=256 * 1024 * 1024,
            # Notices a vanished agent. Generous, because an agent mid-probe or
            # mid-download may answer late.
            ws_ping_interval=30,
            ws_ping_timeout=120,
            timeout_graceful_shutdown=5,
        )
    )
    page = render_dashboard(cfg)
    dashboard = start_dashboard(cfg, page)
    _log.info("flamejobd %s listening on %s", version(), cfg.server.bind)
    main = asyncio.create_task(server.serve())
    site: asyncio.Task[None] | None = None
    try:
        # uvicorn has no "started" event to wait on.
        while not server.started and not main.done():  # noqa: ASYNC110
            await asyncio.sleep(0.05)
        if cfg.web.enabled and not main.done():
            site_https: SiteHttps = app.state.site_https
            site = asyncio.create_task(site_https.run(page, app.state.pool, app.state.cipher))
        await main
    finally:
        if site is not None:
            site.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await site
        if dashboard is not None:
            await dashboard.stop()


def main() -> None:
    init_logging()
    cfg = Config()
    check_secrets(cfg)
    try:
        asyncio.run(serve(cfg))
    except (MigrationError, ValueError) as exc:
        raise SystemExit(f"flamejobd: {exc}") from exc
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
