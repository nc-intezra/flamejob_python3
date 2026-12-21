"""Runtime configuration. Port of ``flamejob-server/src/config.rs``.

Mirrors the Rust figment layering (defaults -> TOML file -> ``FJ_`` env with
``__`` nesting; env wins) with pydantic-settings, and keeps the same defaults so
a deployment's existing ``flamejob.toml`` / ``FJ_*`` env loads unchanged.
"""

from __future__ import annotations

import os
import socket
from typing import Literal

from pydantic import BaseModel, Field
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    TomlConfigSettingsSource,
)


def _hostname() -> str:
    try:
        return socket.gethostname() or "local-host"
    except OSError:
        return "local-host"


def parse_bind(bind: str) -> tuple[str, int]:
    """``host:port`` or ``[v6]:port`` as (host, port). Raises ValueError."""
    host, sep, port = bind.strip().rpartition(":")
    if not sep or not port.isdigit() or int(port) > 65535:
        raise ValueError(f"invalid bind address {bind!r} (expected host:port)")
    return host.strip("[]") or "0.0.0.0", int(port)  # noqa: S104


class ServerCfg(BaseModel):
    bind: str = "0.0.0.0:8443"
    tls_cert: str | None = None
    tls_key: str | None = None


class DatabaseCfg(BaseModel):
    mode: str = "local"
    dsn: str = "postgres://flamejob@localhost/flamejob"
    max_connections: int = 10


class AuthCfg(BaseModel):
    jwt_secret: str = "dev-insecure-change-me"  # noqa: S105  dev default; FJ-001 startup guard rejects it
    token_ttl_hours: int = 1


class HashcatCfg(BaseModel):
    binary: str = "/usr/bin/hashcat"
    data_dir: str = "/var/lib/flamejob"
    workload: int = 3
    files_quota_bytes: int = 0  # 0 = unlimited


class CryptoCfg(BaseModel):
    plaintext_key_file: str | None = None


class SchedulerCfg(BaseModel):
    enabled: bool = True  # False → run API-only (no scheduler); see runtime.py
    chunk_size: int = 50_000_000
    max_chunks: int = 500
    runner: Literal["local", "remote"] = "local"
    local_parallelism: int = 1
    max_concurrent_jobs: int = 8
    local_agent_name: str = Field(default_factory=_hostname)
    # Reservoir fan-out (v2.7.0): a chunk is rate * target_secs, clamped.
    target_secs: int = 900
    chunk_min_len: int = 1024
    chunk_max_len: int = 1_000_000_000
    cold_rate: int = 1_000_000  # sizes an agent's first chunk, before a rate is seen
    reslice_cooldown_secs: int = 60


class TelemetryCfg(BaseModel):
    enabled: bool = True
    sample_interval_secs: int = 5
    history_limit: int = 500


class WebCfg(BaseModel):
    enabled: bool = True
    bind: str = "0.0.0.0:9443"
    tls_cert: str | None = None
    tls_key: str | None = None
    api_base: str | None = None
    theme: str = "mission"
    https_bind: str = "0.0.0.0:443"
    allowed_origins: list[str] = Field(default_factory=list)


class CloudPoolCfg(BaseModel):
    """One ``[[cloud.pools]]`` entry: an agent pool backed by a cloud account."""

    name: str = ""
    provider: str = ""  # runpod | nebius
    agent_pool: str = ""
    gpu: str = ""
    image: str = ""
    gpus_per_instance: int = 1
    min: int = 0
    max: int = 0
    interruptible: bool = False
    cooldown_secs: int = 60
    min_lifetime_secs: int = 300
    usd_per_hour: float = 0.0
    api_key_env: str = ""
    server_endpoint: str = ""
    enroll_token_env: str = ""
    options: dict[str, str] = Field(default_factory=dict)


class CloudCfg(BaseModel):
    enabled: bool = False
    poll_secs: int = 15
    pools: list[CloudPoolCfg] = Field(default_factory=list)


class Config(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="FJ_",
        env_nested_delimiter="__",
        extra="ignore",
    )

    # M1 read-shadow mode: when true, suppress benign side-effect writes (e.g. the
    # API-key last_used stamp) so the Python server can run strictly read-only
    # alongside Rust. Set via FJ_READ_SHADOW=true.
    read_shadow: bool = False
    # Run with the built-in (public) JWT secret. Throwaway development only.
    allow_dev_secret: bool = False

    server: ServerCfg = Field(default_factory=ServerCfg)
    database: DatabaseCfg = Field(default_factory=DatabaseCfg)
    auth: AuthCfg = Field(default_factory=AuthCfg)
    hashcat: HashcatCfg = Field(default_factory=HashcatCfg)
    crypto: CryptoCfg = Field(default_factory=CryptoCfg)
    scheduler: SchedulerCfg = Field(default_factory=SchedulerCfg)
    telemetry: TelemetryCfg = Field(default_factory=TelemetryCfg)
    web: WebCfg = Field(default_factory=WebCfg)
    cloud: CloudCfg = Field(default_factory=CloudCfg)

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # Precedence mirrors figment: env > TOML > defaults. (init_settings lets
        # tests/callers override explicitly and wins over all.)
        path = os.environ.get("FLAMEJOB_CONFIG", "/etc/flamejob/flamejob.toml")
        toml = TomlConfigSettingsSource(settings_cls, toml_file=path)
        return (init_settings, env_settings, toml)
