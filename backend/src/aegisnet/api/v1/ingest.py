"""Ingest routes (FR-1): NDJSON or multipart upload, registry import, batch reads.

The body is streamed to the spool under a hard byte cap before anything parses it
(T-1.4); ``sync`` mode then runs the ingest service inline for at most
``INGEST_SYNC_MAX_LINES`` lines, ``async`` mode opens the batch row and hands the spool
name to the worker (TB-5: ids only). Every request is rate limited per token by count and
by bytes per hour, and every batch creation is audited (T-1.8).
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.responses import JSONResponse
from redis.exceptions import RedisError
from starlette.datastructures import UploadFile

from aegisnet.adapters.files.spool import SpoolTooLargeError
from aegisnet.api.deps import (
    AppServices,
    client_ip,
    correlation_id,
    enforce_limit,
    rate_limit,
    require,
    services,
)
from aegisnet.api.errors import (
    PayloadTooLargeError,
    UploadTimeoutError,
    ValidationFailedError,
)
from aegisnet.api.schemas import (
    SOURCE_LABEL,
    BatchOut,
    BatchPage,
    ImportRequest,
    IngestAccepted,
    Moment,
    RejectOut,
    RejectPage,
)
from aegisnet.domain.auth import Permission, Principal, PrincipalKind
from aegisnet.domain.enums import AuditResult, IngestMethod, IngestStatus, SourceType
from aegisnet.domain.pagination import DEFAULT_LIMIT, MAX_LIMIT
from aegisnet.domain.ports import BatchFilter, BatchProvenance
from aegisnet.logging import get_logger
from aegisnet.services.ingest_service import provenance_for
from aegisnet.services.schedule import sweep_batch

logger = get_logger(__name__)

router = APIRouter(prefix="/api/v1/ingest", tags=["ingest"])

UPLOAD_CHUNK = 64 * 1024


def _actor_ids(principal: Principal) -> tuple[UUID | None, UUID | None]:
    if principal.kind is PrincipalKind.user:
        return principal.id, None
    return None, principal.id


async def _file_chunks(upload: UploadFile) -> AsyncIterator[bytes]:
    while chunk := await upload.read(UPLOAD_CHUNK):
        yield chunk


async def _audit_refusal(
    svc: AppServices, principal: Principal, request: Request, reason: str, **detail: object
) -> None:
    """A refused upload leaves a trail too (api-milestone-1: oversized input is audited)."""
    await svc.audit.record(
        "ingest.refused",
        target_type="ingest",
        result=AuditResult.denied,
        detail={"reason": reason, **detail},
        principal=principal,
        actor_ip=client_ip(request),
        correlation_id=correlation_id(),
    )


async def _spool_body(
    svc: AppServices, request: Request, name: str, declared: str, source_type: SourceType
) -> tuple[IngestMethod, int]:
    """Write the body to the spool under ``name`` and say how it arrived and how large it was."""
    cap_bytes = svc.settings.ingest_max_body_bytes
    content_type = request.headers.get("content-type", "")
    if not content_type.startswith("multipart/form-data"):
        size = await svc.spool.write(name, request.stream(), max_bytes=cap_bytes)
        method = (
            IngestMethod.api_ndjson
            if source_type is SourceType.suricata_eve
            else IngestMethod.api_zeek_log
        )
        return method, size
    if not declared.isdigit():
        raise ValidationFailedError("content-length", "required for multipart uploads")
    form = await request.form(max_files=1, max_fields=4)
    upload = form.get("file")
    if not isinstance(upload, UploadFile):
        raise ValidationFailedError("file", "a multipart part named 'file' is required")
    size = await svc.spool.write(name, _file_chunks(upload), max_bytes=cap_bytes)
    return IngestMethod.api_file, size


@router.post(
    "/eve",
    summary="Ingest Suricata EVE NDJSON (body or multipart file)",
    responses={200: {"model": BatchOut}, 202: {"model": IngestAccepted}},
)
async def ingest_eve(
    request: Request,
    svc: Annotated[AppServices, Depends(services)],
    principal: Annotated[Principal, Depends(require(Permission.ingest_write))],
    source_label: Annotated[str, Query(pattern=SOURCE_LABEL.pattern)],
    mode: Literal["sync", "async"] = "async",
) -> JSONResponse:
    return await _upload(request, svc, principal, source_label, mode, SourceType.suricata_eve)


@router.post(
    "/zeek/{log_kind}",
    summary="Ingest Zeek conn.log or dns.log (JSON or TSV)",
    responses={200: {"model": BatchOut}, 202: {"model": IngestAccepted}},
)
async def ingest_zeek(
    log_kind: Literal["conn", "dns"],
    request: Request,
    svc: Annotated[AppServices, Depends(services)],
    principal: Annotated[Principal, Depends(require(Permission.ingest_write))],
    source_label: Annotated[str, Query(pattern=SOURCE_LABEL.pattern)],
    mode: Literal["sync", "async"] = "async",
) -> JSONResponse:
    return await _upload(
        request, svc, principal, source_label, mode, SourceType(f"zeek_{log_kind}")
    )


async def _upload(
    request: Request,
    svc: AppServices,
    principal: Principal,
    source_label: str,
    mode: Literal["sync", "async"],
    source_type: SourceType,
) -> JSONResponse:
    settings = svc.settings
    await enforce_limit(
        svc.limiter,
        "ingest",
        principal.subject,
        limit=settings.rate_limit_ingest_per_min,
        window_seconds=60,
        fail_open=False,
    )
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > settings.ingest_max_body_bytes:
        await _audit_refusal(svc, principal, request, "body_too_large", declared=int(declared))
        raise PayloadTooLargeError(f"body exceeds {settings.ingest_max_body_bytes} bytes")

    name = svc.spool.new_name()  # minted before the body is read: never derived from it
    deadline = settings.ingest_upload_timeout_seconds
    try:
        # The caps above say how large a body may be; this says how long it may take to
        # arrive, which is the only bound a body delivered one byte at a time ever meets
        # (T-1.4). It covers the multipart parse as well, because that is where a multipart
        # body is actually read.
        async with asyncio.timeout(deadline):
            method, size = await _spool_body(svc, request, name, declared, source_type)
    except SpoolTooLargeError:
        await _audit_refusal(svc, principal, request, "body_too_large")
        raise
    except TimeoutError as error:
        # `Spool.write` unlinks its partial file on any exception, including the cancellation
        # `asyncio.timeout` raises, so the ndjson branch has already cleaned up. `remove` is
        # idempotent and covers the multipart branch, where the deadline can pass before the
        # writer is even reached.
        svc.spool.remove(name)
        await _audit_refusal(svc, principal, request, "upload_timeout", seconds=deadline)
        raise UploadTimeoutError(f"body was not delivered within {deadline} seconds") from error

    try:
        await enforce_limit(
            svc.limiter,
            "ingest_bytes",
            principal.subject,
            limit=settings.rate_limit_ingest_bytes_per_hour,
            window_seconds=3600,
            cost=max(size, 1),
            fail_open=False,
        )
    except Exception:
        svc.spool.remove(name)
        raise

    actor_user_id, actor_token_id = _actor_ids(principal)
    provenance = BatchProvenance(
        source_type=source_type,
        source_label=source_label,
        ingest_method=method,
        actor_user_id=actor_user_id,
        actor_token_id=actor_token_id,
    )
    ip = client_ip(request)

    if mode == "sync":
        cap = settings.ingest_sync_max_lines
        if svc.spool.count_lines(name, stop_above=cap) > cap:
            svc.spool.remove(name)
            await _audit_refusal(svc, principal, request, "sync_lines_exceeded", cap=cap)
            raise PayloadTooLargeError(f"sync mode accepts at most {cap} lines; use mode=async")
        try:
            summary = await svc.ingest.ingest(svc.spool.lines(name), provenance)
        finally:
            svc.spool.remove(name)
        sweeps: list[tuple[datetime, datetime]] = []
        if (
            source_type is SourceType.suricata_eve
            and settings.post_ingest_sweep
            and summary.counts.stored
        ):
            try:
                sweeps = await sweep_batch(svc.detection, summary.batch_id, svc.enqueue_sweep)
            except RedisError:
                # The events are stored, so the upload is not a failure and a second one would
                # only find duplicates. The audit entry says that no sweep was queued.
                logger.error(
                    "post_ingest_sweep_not_queued", extra={"batch_id": str(summary.batch_id)}
                )
        await svc.audit.record(
            "ingest.batch_created",
            target_type="ingest_batch",
            target_id=str(summary.batch_id),
            detail={
                "mode": "sync",
                "sweeps_queued": len(sweeps),
                "method": method.value,
                "source_label": source_label,
                "bytes": size,
                "received": summary.counts.received,
                "stored": summary.counts.stored,
                "duplicate": summary.counts.duplicate,
                "rejected": summary.counts.rejected,
                "status": summary.status.value,
            },
            principal=principal,
            actor_ip=ip,
            correlation_id=correlation_id(),
        )
        return JSONResponse(BatchOut.from_summary(summary).model_dump(mode="json"))

    try:
        batch_id = await svc.ingest.open_batch(provenance)
        await svc.audit.record(
            "ingest.batch_created",
            target_type="ingest_batch",
            target_id=str(batch_id),
            detail={
                "mode": "async",
                "method": method.value,
                "source_label": source_label,
                "bytes": size,
            },
            principal=principal,
            actor_ip=ip,
            correlation_id=correlation_id(),
        )
        await _hand_over(svc, batch_id, svc.enqueue_upload(batch_id, name, source_label))
    except Exception:
        svc.spool.remove(name)
        raise
    accepted = IngestAccepted(
        batch_id=batch_id,
        bytes_received=size,
        accepted_at=datetime.now(tz=UTC),
        poll_url=f"/api/v1/ingest/batches/{batch_id}",
    )
    return JSONResponse(accepted.model_dump(mode="json"), status_code=status.HTTP_202_ACCEPTED)


async def _hand_over(svc: AppServices, batch_id: UUID, queued: Awaitable[str]) -> None:
    """Give a batch to the worker, or close it if the worker cannot be told."""
    try:
        await queued
    except Exception:
        await svc.ingest.abandon(batch_id)
        raise


@router.post(
    "/import",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=IngestAccepted,
    summary="Import a registered dataset (no path is ever accepted)",
    dependencies=[Depends(rate_limit("default"))],
)
async def import_dataset(
    body: ImportRequest,
    request: Request,
    svc: Annotated[AppServices, Depends(services)],
    principal: Annotated[Principal, Depends(require(Permission.ingest_import))],
) -> IngestAccepted:
    resolved = svc.ingest.resolve(svc.settings.samples_dir, body.dataset_id)
    actor_user_id, actor_token_id = _actor_ids(principal)
    provenance = provenance_for(
        resolved, body.source_label, actor_user_id=actor_user_id, actor_token_id=actor_token_id
    )
    batch_id = await svc.ingest.open_batch(provenance)
    await svc.audit.record(
        "ingest.import_requested",
        target_type="ingest_batch",
        target_id=str(batch_id),
        detail={"dataset_id": body.dataset_id, "source_label": body.source_label},
        principal=principal,
        actor_ip=client_ip(request),
        correlation_id=correlation_id(),
    )
    await _hand_over(
        svc, batch_id, svc.enqueue_import(batch_id, body.dataset_id, body.source_label)
    )
    return IngestAccepted(
        batch_id=batch_id,
        bytes_received=resolved.path.stat().st_size,
        accepted_at=datetime.now(tz=UTC),
        poll_url=f"/api/v1/ingest/batches/{batch_id}",
    )


@router.get(
    "/batches",
    response_model=BatchPage,
    summary="List batches, newest first",
    dependencies=[Depends(require(Permission.ingest_read)), Depends(rate_limit("read"))],
)
async def list_batches(
    svc: Annotated[AppServices, Depends(services)],
    batch_status: Annotated[IngestStatus | None, Query(alias="status")] = None,
    source_label: Annotated[str | None, Query(pattern=SOURCE_LABEL.pattern)] = None,
    time_from: Annotated[Moment | None, Query(alias="from")] = None,
    time_to: Annotated[Moment | None, Query(alias="to")] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
    cursor: str | None = None,
) -> BatchPage:
    page = await svc.ingest.list_batches(
        BatchFilter(
            status=batch_status,
            source_label=source_label,
            time_from=time_from,
            time_to=time_to,
            limit=limit,
            cursor=cursor,
        )
    )
    return BatchPage.from_page(page)


@router.get(
    "/batches/{batch_id}",
    response_model=BatchOut,
    summary="One batch",
    dependencies=[Depends(require(Permission.ingest_read)), Depends(rate_limit("read"))],
)
async def get_batch(batch_id: UUID, svc: Annotated[AppServices, Depends(services)]) -> BatchOut:
    from aegisnet.services.ingest_service import BatchNotFoundError

    summary = await svc.ingest.get_batch(batch_id)
    if summary is None:
        raise BatchNotFoundError("unknown batch")
    return BatchOut.from_summary(summary)


@router.get(
    "/batches/{batch_id}/rejects",
    response_model=RejectPage,
    summary="Rejected lines of a batch",
    dependencies=[Depends(require(Permission.ingest_read)), Depends(rate_limit("read"))],
)
async def list_rejects(
    batch_id: UUID,
    svc: Annotated[AppServices, Depends(services)],
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
    cursor: str | None = None,
) -> RejectPage:
    page = await svc.ingest.list_rejects(batch_id, limit=limit, cursor=cursor)
    return RejectPage(
        items=[RejectOut.from_row(r) for r in page.items], next_cursor=page.next_cursor
    )
