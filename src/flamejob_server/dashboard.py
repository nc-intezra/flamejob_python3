"""The dashboard page. Port of ``web.rs``.

``web/dashboard.html`` is the Rust release's file, byte for byte; the server only
replaces its ``"__FJCFG__"`` placeholder with the runtime config.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

from .config import Config
from .routes_files import MAX_FILE_UPLOAD_BYTES
from .version import version

_DASHBOARD_PATH = Path(__file__).resolve().parent / "web" / "dashboard.html"


@lru_cache(maxsize=1)
def _dashboard_html() -> str:
    return _DASHBOARD_PATH.read_text(encoding="utf-8")


def render_dashboard(cfg: Config) -> str:
    api_port = 8443
    tail = cfg.server.bind.rsplit(":", 1)[-1]
    if tail.isdigit():
        api_port = int(tail)
    blob = {
        "apiBase": cfg.web.api_base,  # str or None → JSON null
        "apiPort": api_port,
        "theme": cfg.web.theme,
        "version": version(),
        "uploadLimit": MAX_FILE_UPLOAD_BYTES,
    }
    return _dashboard_html().replace('"__FJCFG__"', _script_json(blob))


def _script_json(blob: Mapping[str, object]) -> str:
    # ``</script>`` in a config value must not end the script block.
    return json.dumps(blob).replace("<", "\\u003c")


def dashboard_router(cfg: Config) -> APIRouter:
    router = APIRouter()
    page = render_dashboard(cfg)

    @router.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def index() -> str:
        return page

    return router
