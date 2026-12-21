from __future__ import annotations

import importlib.metadata
from functools import lru_cache


@lru_cache(maxsize=1)
def version() -> str:
    """The installed release, shown in the dashboard, OpenAPI document and metrics."""
    try:
        return importlib.metadata.version("flamejob")
    except importlib.metadata.PackageNotFoundError:
        return "0.0.0"
