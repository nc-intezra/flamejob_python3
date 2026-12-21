"""File endpoints.

Reads (shared): list_files (ViewJobs) + storage_usage (Ingest).
Writes (Ingest): upload_file + delete_file.

Security fixes folded in (D4):
- Uploads are stored under a server-generated **UUID** name (never the client
  filename), streamed straight to disk while hashing, so a multi-GiB wordlist
  never sits in memory.
- Global storage quota (``[hashcat].files_quota_bytes``, 0 = unlimited) enforced
  as in the Rust server: checked after the write (multipart gives no size up
  front), the just-written file removed and **507** returned if it would exceed
  the cap.
- FJ-007: deleting a file is scoped to its owner (``uploaded_by``); a holder of
  ManageScheduling acts cross-tenant. Reads stay shared.
Mutations are audited (ICD §10).
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
from pathlib import Path
from typing import BinaryIO
from uuid import UUID, uuid4

import anyio
import asyncpg
from fastapi import APIRouter, Depends, Request, status
from python_multipart.exceptions import MultipartParseError
from python_multipart.multipart import MultipartParser, parse_options_header

from flamejob_api.schemas import FileView, StorageUsageView
from flamejob_core import Capability, roles_have

from . import queries
from .audit import audit
from .auth import AuthUser
from .config import Config
from .deps import get_config, get_pool, require
from .errors import BadRequest, Forbidden, InsufficientStorage, Internal, NotFound

router = APIRouter(tags=["files"])
_ingest = require(Capability.INGEST)

_FILE_KINDS = frozenset({"wordlist", "rule", "mask", "other"})
MAX_FILE_UPLOAD_BYTES = 8 * 1024 * 1024 * 1024


@router.get("/files")
async def list_files(
    _user: object = Depends(require(Capability.VIEW_JOBS)),
    pool: asyncpg.Pool = Depends(get_pool),
) -> list[FileView]:
    async with pool.acquire() as conn:
        return await queries.list_files(conn)


@router.get("/files/usage")
async def storage_usage(
    _user: object = Depends(require(Capability.INGEST)),
    pool: asyncpg.Pool = Depends(get_pool),
    cfg: Config = Depends(get_config),
) -> StorageUsageView:
    async with pool.acquire() as conn:
        return await queries.storage_usage(conn, cfg)


def _human_bytes(n: int) -> str:
    for size, unit in ((1 << 30, "GiB"), (1 << 20, "MiB"), (1 << 10, "KiB")):
        if n >= size:
            return f"{n / size:.1f} {unit}"
    return f"{n} B"


class _Upload:
    """Writes the ``file`` part of a multipart body to disk as it arrives. Starlette's
    form parser would first spool the whole upload to /tmp, then copy it."""

    def __init__(self, boundary: bytes, out: BinaryIO) -> None:
        self.filename: str | None = None
        self.size = 0
        self.sha256 = hashlib.sha256()
        self.done = False
        self._out = out
        self._kind = bytearray()
        self._field = b""
        self._header: tuple[bytearray, bytearray] = (bytearray(), bytearray())
        self._disposition = b""
        self._parser = MultipartParser(
            boundary,
            {
                "on_part_begin": self._part_begin,
                "on_header_field": lambda d, a, b: self._header[0].extend(d[a:b]),
                "on_header_value": lambda d, a, b: self._header[1].extend(d[a:b]),
                "on_header_end": self._header_end,
                "on_headers_finished": self._headers_finished,
                "on_part_data": self._part_data,
                "on_end": self._end,
            },
        )

    @property
    def kind(self) -> str:
        kind = self._kind.decode("utf-8", "replace")
        return kind if kind in _FILE_KINDS else "other"

    def feed(self, data: bytes) -> None:
        self._parser.write(data)

    def _part_begin(self) -> None:
        self._disposition = b""

    def _header_end(self) -> None:
        if bytes(self._header[0]).lower() == b"content-disposition":
            self._disposition = bytes(self._header[1])
        self._header = (bytearray(), bytearray())

    def _headers_finished(self) -> None:
        _, params = parse_options_header(self._disposition)
        self._field = params.get(b"name", b"")
        if self._field == b"file":
            if self.filename is not None:
                raise BadRequest("only one file per upload")
            self.filename = params.get(b"filename", b"").decode("utf-8", "replace")

    def _part_data(self, data: bytes, start: int, end: int) -> None:
        if self._field == b"file":
            chunk = data[start:end]
            self._out.write(chunk)
            self.sha256.update(chunk)
            self.size += len(chunk)
        elif self._field == b"kind" and len(self._kind) < 64:
            self._kind.extend(data[start:end])

    def _end(self) -> None:
        self.done = True


_UPLOAD_BODY = {
    "requestBody": {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "required": ["file"],
                    "properties": {
                        "file": {"type": "string", "format": "binary"},
                        "kind": {"type": "string", "enum": ["wordlist", "rule", "mask", "other"]},
                    },
                }
            }
        },
    }
}


async def _receive(request: Request, path: Path) -> _Upload:
    media, params = parse_options_header(request.headers.get("content-type", ""))
    boundary = params.get(b"boundary")
    if media != b"multipart/form-data" or not boundary:
        raise BadRequest("expected a multipart/form-data body")
    with path.open("wb") as out:
        upload = _Upload(boundary, out)
        received = 0
        async for chunk in request.stream():
            received += len(chunk)
            if received > MAX_FILE_UPLOAD_BYTES:
                raise BadRequest("upload exceeds the 8 GiB limit")
            await asyncio.to_thread(upload.feed, chunk)
    if not upload.done:
        raise BadRequest("the upload ended early")
    if not upload.filename:
        raise BadRequest("missing file field")
    return upload


@router.post("/files", status_code=status.HTTP_201_CREATED, openapi_extra=_UPLOAD_BODY)
async def upload_file(
    request: Request,
    user: AuthUser = Depends(_ingest),
    pool: asyncpg.Pool = Depends(get_pool),
    cfg: Config = Depends(get_config),
) -> FileView:
    file_id = uuid4()
    # Absolute, because hashcat and the agents' download route open this path later.
    data_dir = Path(os.path.abspath(cfg.hashcat.data_dir))  # noqa: ASYNC240  no I/O
    path = data_dir / "files" / str(file_id)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        upload = await _receive(request, path)
        await _check_quota(pool, cfg, upload.size)
        view = FileView(
            id=file_id,
            name=upload.filename or "",
            kind=upload.kind,
            size_bytes=upload.size,
            sha256=upload.sha256.hexdigest(),
        )
        async with pool.acquire() as conn:
            await conn.execute(
                "INSERT INTO files (id, name, kind, path, size_bytes, sha256, uploaded_by) "
                "VALUES ($1,$2,$3::file_kind,$4,$5,$6,$7)",
                view.id,
                view.name,
                view.kind,
                str(path),
                view.size_bytes,
                view.sha256,
                user.id,
            )
    except BaseException as exc:
        with contextlib.suppress(OSError):
            path.unlink()
        if isinstance(exc, MultipartParseError):
            raise BadRequest(f"malformed multipart body: {exc}") from exc
        if isinstance(exc, OSError):
            raise Internal(str(exc)) from exc
        raise
    await audit(
        pool, user.id, "file.upload", "file", str(file_id), detail={"bytes": upload.size}
    )
    return view


async def _check_quota(pool: asyncpg.Pool, cfg: Config, size: int) -> None:
    """Checked after the write, as in Rust: multipart doesn't say the size up front."""
    quota = cfg.hashcat.files_quota_bytes
    if quota <= 0:
        return
    async with pool.acquire() as conn:
        used = await conn.fetchval("SELECT COALESCE(SUM(size_bytes), 0)::bigint FROM files")
    if used + size > quota:
        raise InsufficientStorage(
            f"storage quota exceeded: {_human_bytes(used)} in use + {_human_bytes(size)} "
            f"would exceed the {_human_bytes(quota)} limit"
        )


@router.delete("/files/{file_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_file(
    file_id: UUID,
    user: AuthUser = Depends(_ingest),
    pool: asyncpg.Pool = Depends(get_pool),
) -> None:
    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            "SELECT path, uploaded_by FROM files WHERE id = $1", file_id
        )
        if row is None:
            raise NotFound("file not found")
        # FJ-007: only the owner (or a ManageScheduling holder) may delete.
        if row["uploaded_by"] != user.id and not roles_have(
            user.roles, Capability.MANAGE_SCHEDULING
        ):
            raise Forbidden("not your file")
        await conn.execute("DELETE FROM files WHERE id = $1", file_id)
    if row["path"]:
        await anyio.Path(row["path"]).unlink(missing_ok=True)
    await audit(pool, user.id, "file.delete", "file", str(file_id))
