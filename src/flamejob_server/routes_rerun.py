"""Re-run/extend, lineage and failure diagnosis (``/jobs/{id}/...``)."""

from __future__ import annotations

from uuid import UUID

import asyncpg
from fastapi import APIRouter, Depends, Response, status
from pydantic import ValidationError

from flamejob_api.schemas import (
    ArgMode,
    ChunkFailure,
    DiagnosisEntry,
    JobConfig,
    JobDiagnosis,
    LineageEntry,
    LineageView,
    RerunRequest,
    RerunResponse,
)
from flamejob_core import Capability, JobState, TaskState, diagnose

from . import rerun_prefill as rp
from .audit import audit
from .auth import AuthUser
from .deps import get_pool, get_submitter, require
from .errors import BadRequest, Internal, NotFound
from .submit import Submitter

router = APIRouter(tags=["jobs"])
_view_jobs = require(Capability.VIEW_JOBS)

_NO_CUSTOM_CARDS = (0, 0, 0, 0)  # charset sizes are unknown here: preview says "unknown"


def _searched(cfg: JobConfig) -> str | None:
    k = rp.mask_keyspace(cfg.mask, _NO_CUSTOM_CARDS) if cfg.mask is not None else None
    return None if k is None else str(k)


async def _check_wordlist(pool: asyncpg.Pool, file_id: UUID) -> None:
    async with pool.acquire() as conn:
        kind = await conn.fetchval("SELECT kind::text FROM files WHERE id = $1", file_id)
    if kind is None:
        raise BadRequest(f"wordlist {file_id} not found")
    if kind != "wordlist":
        raise BadRequest(f"file {file_id} is a {kind}, not a wordlist")


def _drop_unused_inputs(cfg: JobConfig, attack_mode: int) -> JobConfig:
    """After an attack-mode change, shed the parent's inputs the new mode can't use."""
    w1, w2, mask = rp.ATTACK_INPUTS.get(attack_mode, (True, True, True))
    return cfg.model_copy(
        update={
            "wordlist_file_id": cfg.wordlist_file_id if w1 else None,
            "wordlist_file_id2": cfg.wordlist_file_id2 if w2 else None,
            "mask": cfg.mask if mask else None,
            "rule_file_ids": cfg.rule_file_ids if attack_mode == 0 else [],
        }
    )


@router.post(
    "/jobs/{job_id}/rerun",
    status_code=status.HTTP_201_CREATED,
    responses={200: {"model": RerunResponse, "description": "Preview only (no job created)"}},
)
async def rerun_job(
    job_id: UUID,
    body: RerunRequest,
    response: Response,
    user: AuthUser = Depends(require(Capability.SUBMIT_JOBS)),
    pool: asyncpg.Pool = Depends(get_pool),
    submitter: Submitter = Depends(get_submitter),
) -> RerunResponse:
    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            "SELECT j.config, j.attack_mode, j.hashlist_id, j.name, h.hash_type "
            "FROM jobs j JOIN hashlists h ON h.id = j.hashlist_id WHERE j.id = $1",
            job_id,
        )
    if row is None:
        raise NotFound("parent job not found")
    try:
        parent = JobConfig.model_validate_json(row["config"])
    except ValidationError as exc:
        raise Internal(f"corrupt parent config: {exc}") from exc
    for file_id in (body.wordlist_file_id, body.wordlist_file_id2):
        if file_id is not None:
            await _check_wordlist(pool, file_id)

    cfg, mode = rp.merge_config(
        parent,
        row["attack_mode"],
        rp.RerunOverrides(
            attack_mode=body.attack_mode,
            mask=body.mask,
            arg_mode=body.arg_mode,
            custom_raw=body.custom_raw,
            wordlist_file_id=body.wordlist_file_id,
            wordlist_file_id2=body.wordlist_file_id2,
            extra_args=body.extra_args,
        ),
    )
    full_custom = cfg.arg_mode is ArgMode.FULL_CUSTOM
    if mode != row["attack_mode"] and not full_custom:
        cfg = _drop_unused_inputs(cfg, mode)

    preview_k: str | None = None
    provenance: str | None = None
    if body.extend_to_len is not None and body.mask is None and not full_custom:
        if parent.mask is None:
            raise BadRequest("parent job has no mask to extend")
        style = rp.ExtendStyle.INCREMENT_FROM if body.extend_increment else (
            rp.ExtendStyle.LENGTH_ONLY
        )
        try:
            ext = rp.plan_length_extension(
                parent.mask, body.extend_to_len, style, _NO_CUSTOM_CARDS, f"#{job_id}"
            )
        except ValueError as exc:
            raise BadRequest(str(exc)) from exc
        cfg = cfg.model_copy(
            update={
                "mask": ext.plan.mask,
                "extra_args": [*cfg.extra_args, *ext.plan.extra_args],
            }
        )
        provenance = ext.provenance
        preview_k = None if ext.new_keyspace is None else str(ext.new_keyspace)
    if preview_k is None:
        preview_k = _searched(cfg)

    if mode != row["attack_mode"] and not full_custom:
        problem = rp.check_attack_inputs(
            mode,
            rp.AvailableResources(
                has_wordlist1=cfg.wordlist_file_id is not None,
                has_wordlist2=cfg.wordlist_file_id2 is not None,
                has_mask=bool(cfg.mask),
            ),
            bool(cfg.rule_file_ids),
        )
        if problem is not None:
            raise BadRequest(problem)

    optimized = any(a in ("-O", "--optimized-kernel-enable") for a in cfg.extra_args)
    warning = rp.optimized_cap_warning(mode, cfg.mask, optimized, row["hash_type"])
    out = RerunResponse(
        effective_mask=cfg.mask,
        new_keyspace_preview=preview_k,
        provenance=provenance,
        warnings=[warning] if warning is not None else [],
    )
    if body.preview:
        response.status_code = status.HTTP_200_OK
        return out

    kind = "rerun" if body.extend_to_len is None else "extend"
    out.job = await submitter.submit(
        user,
        body.name if body.name is not None else f"{row['name']} (re-run)",
        row["hashlist_id"],
        mode,
        cfg,
        lineage=(job_id, kind),
    )
    await audit(
        pool,
        user.id,
        "job.rerun",
        "job",
        str(out.job.id),
        detail={
            "parent_job_id": str(job_id),
            "lineage_kind": kind,
            "reason": body.reason or "",
        },
    )
    return out


def _summary(cfg: JobConfig, attack_mode: int) -> str:
    parts = [f"-a {attack_mode}"]
    if cfg.mask is not None:
        parts.append(f"mask={cfg.mask}")
    if cfg.wordlist_file_id is not None:
        parts.append("wordlist")
    if cfg.wordlist_file_id2 is not None:
        parts.append("wordlist2")
    if cfg.rule_file_ids:
        parts.append(f"{len(cfg.rule_file_ids)} rule(s)")
    if cfg.extra_args:
        parts.append(f"+{len(cfg.extra_args)} tuning flag(s)")
    return " ".join(parts)


def _entry(r: asyncpg.Record) -> LineageEntry:
    try:
        cfg = JobConfig.model_validate_json(r["config"])
    except ValidationError:
        cfg = JobConfig()
    return LineageEntry(
        id=r["id"],
        name=r["name"],
        attack_mode=r["attack_mode"],
        config_summary=_summary(cfg, r["attack_mode"]),
        searched_keyspace=_searched(cfg),
        parent_job_id=r["parent_job_id"],
        lineage_kind=r["lineage_kind"],
    )


@router.get("/jobs/{job_id}/lineage")
async def job_lineage(
    job_id: UUID,
    _user: AuthUser = Depends(_view_jobs),
    pool: asyncpg.Pool = Depends(get_pool),
) -> LineageView:
    async with pool.acquire() as conn:
        # UNION (not UNION ALL) also ends the walk if a cycle ever got in.
        chain = await conn.fetch(
            "WITH RECURSIVE chain AS ("
            "SELECT id, name, attack_mode, config, parent_job_id, lineage_kind "
            "FROM jobs WHERE id = $1 "
            "UNION SELECT j.id, j.name, j.attack_mode, j.config, j.parent_job_id, j.lineage_kind "
            "FROM jobs j JOIN chain c ON j.id = c.parent_job_id) SELECT * FROM chain",
            job_id,
        )
        if not chain:
            raise NotFound("job not found")
        children = await conn.fetch(
            "SELECT id, name, attack_mode, config, parent_job_id, lineage_kind "
            "FROM jobs WHERE parent_job_id = $1 ORDER BY created_at, id",
            job_id,
        )
    by_id = {r["id"]: r for r in chain}
    order = rp.order_ancestry(job_id, {r["id"]: r["parent_job_id"] for r in chain})
    return LineageView(
        job_id=job_id,
        ancestry=[_entry(by_id[i]) for i in order if i in by_id],
        children=[_entry(r) for r in children],
    )


@router.get("/jobs/{job_id}/diagnosis")
async def job_diagnosis(
    job_id: UUID,
    _user: AuthUser = Depends(_view_jobs),
    pool: asyncpg.Pool = Depends(get_pool),
) -> JobDiagnosis:
    async with pool.acquire() as conn:
        head = await conn.fetchrow(
            "SELECT name, state::text AS state, error, finished_at, false AS archived "
            "FROM jobs WHERE id = $1 UNION ALL "
            "SELECT name, state::text, error, finished_at, true FROM job_history "
            "WHERE id = $1 AND id NOT IN (SELECT id FROM jobs) LIMIT 1",
            job_id,
        )
        if head is None:
            raise NotFound("job not found")
        rows = await conn.fetch(
            "SELECT id, keyspace_offset, keyspace_len, state::text AS state, failures, "
            "last_error_agent, last_error, updated_at FROM tasks "
            "WHERE job_id = $1 AND last_error IS NOT NULL ORDER BY updated_at DESC LIMIT 50",
            job_id,
        )
    chunks = [
        ChunkFailure(
            task_id=r["id"],
            keyspace_offset=r["keyspace_offset"],
            keyspace_len=r["keyspace_len"],
            state=TaskState(r["state"]),
            failures=r["failures"],
            agent=r["last_error_agent"],
            error=r["last_error"],
            updated_at=r["updated_at"],
        )
        for r in rows
    ]
    texts = list(dict.fromkeys([*([head["error"]] if head["error"] else []),
                                *(c.error for c in chunks)]))
    if not texts and head["state"] == "error":
        texts = ["chunk failed after retries"]  # failed before v2.7.3 kept the reason
    found = diagnose("\n".join(texts)) if texts else []
    return JobDiagnosis(
        job_id=job_id,
        name=head["name"],
        state=JobState(head["state"]),
        archived=head["archived"],
        error=head["error"],
        finished_at=head["finished_at"],
        chunks=chunks,
        diagnoses=[
            DiagnosisEntry(code=d.code, title=d.title, cause=d.cause, fixes=list(d.fixes))
            for d in found
        ],
    )
