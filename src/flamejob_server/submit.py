"""The one path every job submission takes (new job or re-run). Port of
``submit_job_core`` and the argument resolution around ``hcargs``.

FJ-004: arguments are validated here on every submission, whatever the UI claimed.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import UUID, uuid4

import asyncpg

from flamejob_api.schemas import (
    ArgDiagnostic,
    ArgMode,
    ArgValidateRequest,
    ArgValidateResponse,
    DerivedConfig,
    JobConfig,
    JobUpdated,
    JobView,
    ResolvedResource,
)
from flamejob_core import JobState, order_positionals

from . import hcargs
from .auth import AuthUser
from .errors import BadRequest, TooManyRequests
from .events import EventBus
from .hub import AgentHub
from .pools import compute_eligibility
from .rerun_prefill import AvailableResources, check_attack_inputs

_NOT_RESOLVED = {
    "not_found": "no ingested {kind} named `{raw}` — upload it first, or reference it as "
    "@{kind}:<id>",
    "ambiguous": "`{raw}` matches more than one ingested {kind} — disambiguate with @{kind}:<id>",
    "wrong_kind": "`{raw}` is not a {kind}",
}


async def _resolve(
    conn: asyncpg.Connection, ref: hcargs.ResourceRef, kind: str
) -> ResolvedResource:
    """Map a file named in a custom command to an ingested file. Never a path."""
    file_id: UUID | None = None
    if ref.explicit_id is not None:
        found = await conn.fetchval("SELECT kind::text FROM files WHERE id = $1", ref.explicit_id)
        if found is None:
            status = "not_found"
        elif found == kind:
            status, file_id = "resolved", ref.explicit_id
        else:
            status = "wrong_kind"
    else:
        rows = await conn.fetch(
            "SELECT id FROM files WHERE name = $1 AND kind::text = $2", ref.raw, kind
        )
        if len(rows) == 1:
            status, file_id = "resolved", rows[0]["id"]
        else:
            status = "ambiguous" if rows else "not_found"
    return ResolvedResource(raw=ref.raw, file_id=file_id, status=status)


async def _resolve_or_400(conn: asyncpg.Connection, ref: hcargs.ResourceRef, kind: str) -> UUID:
    r = await _resolve(conn, ref, kind)
    if r.file_id is None:
        raise BadRequest(_NOT_RESOLVED[r.status].format(kind=kind, raw=r.raw))
    return r.file_id


async def _parse_full_custom(
    conn: asyncpg.Connection, hashlist_id: UUID, config: JobConfig
) -> tuple[int, JobConfig]:
    raw = config.custom_raw
    if raw is None or not raw.strip():
        raise BadRequest("full-custom mode requires a command in custom_raw")
    parsed = hcargs.parse_full(hcargs.tokenize(raw))
    if not parsed.ok:
        raise BadRequest(parsed.error_summary())
    if parsed.attack_mode is None:
        raise BadRequest("missing attack mode")
    if parsed.hash_type is not None:
        actual = await conn.fetchval("SELECT hash_type FROM hashlists WHERE id = $1", hashlist_id)
        if actual is not None and actual != parsed.hash_type:
            raise BadRequest(
                f"-m {parsed.hash_type} doesn't match the selected hashlist's hash type ({actual})"
            )
    w1, w2 = parsed.wordlist, parsed.wordlist2
    return parsed.attack_mode, JobConfig(
        wordlist_file_id=await _resolve_or_400(conn, w1, "wordlist") if w1 else None,
        wordlist_file_id2=await _resolve_or_400(conn, w2, "wordlist") if w2 else None,
        rule_file_ids=[await _resolve_or_400(conn, r, "rule") for r in parsed.rules],
        mask=parsed.mask,
        extra_args=parsed.extra_args,
        custom_raw=raw,
        arg_mode=ArgMode.FULL_CUSTOM,
        fanout=config.fanout,
        burst=config.burst,
    )


def _check_structured(attack_mode: int, config: JobConfig) -> None:
    problem = check_attack_inputs(
        attack_mode,
        AvailableResources(
            has_wordlist1=config.wordlist_file_id is not None,
            has_wordlist2=config.wordlist_file_id2 is not None,
            has_mask=bool(config.mask and config.mask.strip()),
        ),
        bool(config.rule_file_ids),
    )
    if problem is not None:
        raise BadRequest(problem)
    if config.mask is not None and config.mask.startswith("-"):
        # The mask is a positional: a leading dash would reach hashcat as an option.
        raise BadRequest("a mask can't start with `-`")
    report = hcargs.validate(config.extra_args, attack_mode)
    if not report.ok:
        raise BadRequest(report.error_summary())


@dataclass
class Submitter:
    pool: asyncpg.Pool
    hub: AgentHub
    events: EventBus

    async def submit(
        self,
        user: AuthUser,
        name: str,
        hashlist_id: UUID,
        attack_mode: int,
        config: JobConfig,
        priority: int | None = None,
        lineage: tuple[UUID, str] | None = None,
    ) -> JobView:
        async with self.pool.acquire() as conn:
            if config.arg_mode is ArgMode.FULL_CUSTOM:
                attack_mode, config = await _parse_full_custom(conn, hashlist_id, config)
            else:
                _check_structured(attack_mode, config)
            # A burst policy is set only by POST /jobs/{id}/scale, which checks
            # ManageCloud and the hashlist's sensitivity; one sent here is dropped.
            config = config.model_copy(update={"burst": None})
            total = await conn.fetchval("SELECT total FROM hashlists WHERE id = $1", hashlist_id)
            if total is None:
                raise BadRequest("hashlist not found")
            # Derived from the owner's verified groups, never from the request.
            group, pools = await compute_eligibility(conn, user.id)
            if group is not None:
                await _check_submit_quota(conn, group)
            job_id = uuid4()
            prio = 100 if priority is None else priority
            parent, kind = lineage if lineage is not None else (None, None)
            created = await conn.fetchval(
                "INSERT INTO jobs (id, name, owner_user_id, hashlist_id, attack_mode, config, "
                "priority, owner_group_sid, eligible_pool_ids, parent_job_id, lineage_kind) "
                "VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11) "
                "RETURNING created_at",
                job_id,
                name,
                user.id,
                hashlist_id,
                attack_mode,
                config.model_dump_json(),
                prio,
                group,
                pools,
                parent,
                kind,
            )
        self.events.publish(JobUpdated(job_id=job_id, state=JobState.QUEUED))
        self.hub.wake.set()
        return JobView(
            id=job_id,
            name=name,
            hashlist_id=hashlist_id,
            state=JobState.QUEUED,
            priority=prio,
            created_at=created or datetime.now(timezone.utc),
            progress=0.0,
            speed=0,
            cracked=0,
            total=total,
            parent_job_id=parent,
        )


async def _check_submit_quota(conn: asyncpg.Connection, group: str) -> None:
    limit = await conn.fetchval(
        "SELECT max_submit_jobs FROM group_quota WHERE group_sid = $1", group
    )
    if limit is None:
        return
    active = await conn.fetchval(
        "SELECT count(*) FROM jobs WHERE owner_group_sid = $1 "
        "AND state IN ('queued','assigned','running')",
        group,
    )
    if active >= limit:
        raise TooManyRequests(
            f"your group's submit limit is reached ({limit} queued/running jobs) — "
            "wait for one to finish"
        )


def _diagnostics(errors: list[hcargs.Diagnostic]) -> list[ArgDiagnostic]:
    return [ArgDiagnostic(index=d.index, token=d.token, reason=d.reason) for d in errors]


async def validate_args(pool: asyncpg.Pool, body: ArgValidateRequest) -> ArgValidateResponse:
    """The verdict on typed arguments, with no side effects."""
    tokens = hcargs.tokenize(body.raw)
    if body.mode is not ArgMode.FULL_CUSTOM:
        report = hcargs.validate(tokens, body.attack_mode)
        return ArgValidateResponse(
            ok=report.ok,
            normalized=report.normalized,
            effective_preview=hcargs.effective_preview(body.attack_mode, report.normalized),
            errors=_diagnostics(report.errors),
        )

    parsed = hcargs.parse_full(tokens)
    errors = _diagnostics(parsed.errors)
    ok = parsed.ok
    async with pool.acquire() as conn:
        if parsed.hash_type is not None and body.hashlist_id is not None:
            actual = await conn.fetchval(
                "SELECT hash_type FROM hashlists WHERE id = $1", body.hashlist_id
            )
            if actual is not None and actual != parsed.hash_type:
                ok = False
                errors.append(
                    ArgDiagnostic(
                        index=0,
                        token=f"-m {parsed.hash_type}",
                        reason=f"doesn't match the selected hashlist's hash type ({actual})",
                    )
                )
        w1, w2 = parsed.wordlist, parsed.wordlist2
        wordlist = await _resolve(conn, w1, "wordlist") if w1 else None
        wordlist2 = await _resolve(conn, w2, "wordlist") if w2 else None
        rules = [await _resolve(conn, r, "rule") for r in parsed.rules]
    for res in [wordlist, wordlist2, *rules]:
        if res is not None and res.status != "resolved":
            ok = False
            errors.append(
                ArgDiagnostic(
                    index=0,
                    token=res.raw,
                    reason=f"{res.status.replace('_', ' ')} — reference an ingested file "
                    "by name, or as @kind:<id>",
                )
            )
    mode = parsed.attack_mode or 0
    positionals = order_positionals(
        mode, w1.raw if w1 else None, w2.raw if w2 else None, parsed.mask
    )
    preview = [
        "hashcat",
        "-m",
        "<from hashlist>" if parsed.hash_type is None else str(parsed.hash_type),
        "-a",
        str(mode),
        *(p for p in positionals if p is not None),
    ]
    for r in parsed.rules:
        preview += ["-r", r.raw]
    preview += ["--session=<id>", "--outfile=<managed>", "--quiet", *parsed.extra_args]
    return ArgValidateResponse(
        ok=ok,
        normalized=parsed.extra_args,
        effective_preview=preview,
        errors=errors,
        derived=DerivedConfig(
            attack_mode=mode,
            hash_type=parsed.hash_type,
            wordlist=wordlist,
            wordlist2=wordlist2,
            rules=rules,
            mask=parsed.mask,
        ),
    )
