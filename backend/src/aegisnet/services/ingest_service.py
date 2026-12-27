"""Ingest use-case: lines in, a finished batch out (FR-1.4, FR-1.5, FR-1.6).

Streams NDJSON line by line, never holding a whole file. Each line goes through the pure
normaliser; events are written in chunks with ``INSERT ... ON CONFLICT DO NOTHING`` on
``event_hash`` so a re-ingest stores nothing new and reports every line as a duplicate;
rejects are written per line with their reason code; the batch row records the counts,
the provenance and the outcome. A bad line never fails the batch. Exceeding the line
budget does: the batch is marked ``failed`` and :class:`IngestLimitExceededError` is
raised, with whatever was stored before the limit left in place (it was valid).

An import can be cut off, because the worker was stopped or the database went away. Going through
the same lines again finishes it (ADR-045), and its batch says afterwards what one uninterrupted
import would have said.

The clock is injected so tests are deterministic; ``started_at`` is captured once per
batch and is also the reference for the timestamp sanity window (T-1.7).
"""

from __future__ import annotations

from collections.abc import AsyncIterable, AsyncIterator, Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final
from uuid import UUID

from aegisnet.adapters.db.engine import value_refused
from aegisnet.adapters.files.ndjson import read_lines
from aegisnet.adapters.files.registry import (
    RegistryError,
    ResolvedDataset,
    load_registry,
    resolve_dataset,
)
from aegisnet.config import Settings
from aegisnet.domain.detectors import window_bucket
from aegisnet.domain.enums import IngestMethod, IngestStatus, SourceType
from aegisnet.domain.eve.limits import ParseLimits
from aegisnet.domain.eve.normalizer import TimestampWindow, normalize_line
from aegisnet.domain.models import NormalizedEvent, Reject
from aegisnet.domain.pagination import check_limit, decode_int, decode_time_id
from aegisnet.domain.ports import (
    BatchCounts,
    BatchFilter,
    BatchProvenance,
    BatchSummary,
    ImportedBatch,
    IngestStore,
    Page,
    RejectedLine,
    RejectRow,
)
from aegisnet.domain.storable import MAX_INTEGER
from aegisnet.domain.zeek import ZeekReader
from aegisnet.logging import get_logger

logger = get_logger(__name__)

HOUR_SECONDS: Final = 3600
DEFAULT_CHUNK_SIZE: Final = 500
DEFAULT_LIMIT_ROWS: Final = 50


Line = bytes | str


class IngestLimitExceededError(Exception):
    """The batch broke a batch-level limit (line count). Per-line limits never raise."""


class BatchNotFoundError(Exception):
    pass


def lines_at_fault(error: BaseException) -> bool:
    """Whether an import failed because of what is in the file, so that it would fail again."""
    return isinstance(error, IngestLimitExceededError) or value_refused(error)


def utc_now() -> datetime:
    return datetime.now(tz=UTC)


@dataclass(frozen=True, slots=True)
class IngestLimits:
    max_lines: int
    parse: ParseLimits
    window: TimestampWindow


@dataclass(slots=True)
class _Progress:
    """How far one ingest has got. Mutable on purpose: see `IngestService._consume`."""

    counts: BatchCounts = field(default_factory=BatchCounts)
    limit_hit: bool = False
    hours: set[datetime] = field(default_factory=set)


class IngestService:
    def __init__(
        self,
        store: IngestStore,
        limits: IngestLimits,
        *,
        clock: Callable[[], datetime] = utc_now,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> None:
        if chunk_size < 1:
            raise ValueError("chunk_size must be positive")
        self._store = store
        self._limits = limits
        self._clock = clock
        self._chunk_size = chunk_size

    # ---------------------------------------------------------------- batches
    async def open_batch(self, provenance: BatchProvenance, batch_id: UUID | None = None) -> UUID:
        """Create the batch row ahead of processing, e.g. before enqueueing async work."""
        return await self._store.open_batch(provenance, self._clock(), batch_id)

    async def abandon(self, batch_id: UUID, *, idle_since: datetime | None = None) -> bool:
        """Close a batch that nobody will finish, so that it does not look as if it were still
        waiting for a worker. One that is finished stays as it is, and so does one that somebody
        has touched after ``idle_since``. The answer is False then."""
        return await self._store.abandon_batch(batch_id, self._clock(), idle_since)

    async def idle_batches(self, since: datetime) -> Sequence[UUID]:
        return await self._store.idle_batches(since)

    async def get_batch(self, batch_id: UUID) -> BatchSummary | None:
        return await self._store.get_batch(batch_id)

    async def list_batches(self, query: BatchFilter) -> Page[BatchSummary]:
        check_limit(query.limit)
        if query.cursor is not None:
            decode_time_id(query.cursor)
        return await self._store.list_batches(query)

    async def list_rejects(
        self, batch_id: UUID, *, limit: int = DEFAULT_LIMIT_ROWS, cursor: str | None = None
    ) -> Page[RejectRow]:
        check_limit(limit)
        if cursor is not None:
            decode_int(cursor, most=MAX_INTEGER)
        if await self._store.get_batch(batch_id) is None:
            raise BatchNotFoundError("unknown batch")
        return await self._store.list_rejects(batch_id, limit=limit, cursor=cursor)

    async def ingest(
        self,
        lines: Iterable[bytes | str] | AsyncIterable[bytes | str],
        provenance: BatchProvenance | None = None,
        *,
        batch_id: UUID | None = None,
        lines_are_kept: bool = False,
    ) -> ImportedBatch:
        """``lines_are_kept`` says that the caller will come back with the same lines if it was
        not they that failed. The batch is then left open."""
        started_at = self._clock()
        if batch_id is None:
            if provenance is None:
                raise ValueError("a new batch needs its provenance")
            batch_id = await self._store.open_batch(provenance, started_at)
        batch = await self._store.get_batch(batch_id)
        if batch is None:
            raise BatchNotFoundError("unknown batch")
        source, label = batch.source_type, batch.source_label
        cut_off_before = batch.status is not IngestStatus.received
        reader = (
            None
            if source is SourceType.suricata_eve
            else ZeekReader(source, label, self._limits.parse)
        )
        await self._store.mark_normalizing(batch_id, started_at)

        progress = _Progress()
        status = IngestStatus.complete
        try:
            await self._consume(batch_id, lines, started_at, progress, reader)
            if cut_off_before and progress.hours:
                progress.counts = await self._with_what_was_stored_before(batch_id, progress)
        except Exception as error:
            status = IngestStatus.failed
            logger.error(
                "ingest_batch_failed",
                extra={"batch_id": str(batch_id), "received": progress.counts.received},
                exc_info=True,
            )
            if lines_at_fault(error) or not lines_are_kept:
                await self._store.finish_batch(batch_id, status, progress.counts, self._clock())
            raise
        if progress.limit_hit:
            status = IngestStatus.failed
        await self._store.finish_batch(batch_id, status, progress.counts, self._clock())
        logger.info(
            "ingest_batch_finished",
            extra={
                "batch_id": str(batch_id),
                "status": status.value,
                "received": progress.counts.received,
                "stored": progress.counts.stored,
                "duplicate": progress.counts.duplicate,
                "rejected": progress.counts.rejected,
            },
        )
        if progress.limit_hit:
            raise IngestLimitExceededError(
                f"batch exceeds the {self._limits.max_lines}-line limit; "
                f"marked failed after {progress.counts.received} lines"
            )
        summary = await self._store.get_batch(batch_id)
        if summary is None:  # pragma: no cover - the row was written moments ago
            raise RuntimeError("batch vanished during ingest")
        return ImportedBatch.of(summary, progress.hours)

    async def _with_what_was_stored_before(
        self, batch_id: UUID, progress: _Progress
    ) -> BatchCounts:
        """The lines that the batch itself had stored before it was cut off have just been found
        again. They are not duplicates."""
        stored = await self._store.count_events(
            batch_id, min(progress.hours), max(progress.hours) + timedelta(seconds=HOUR_SECONDS)
        )
        good = progress.counts.stored + progress.counts.duplicate
        return replace(progress.counts, stored=stored, duplicate=good - stored)

    async def _consume(
        self,
        batch_id: UUID,
        lines: Iterable[bytes | str] | AsyncIterable[bytes | str],
        started_at: datetime,
        progress: _Progress,
        reader: ZeekReader | None,
    ) -> None:
        """Normalise and store the lines in chunks. The counts live on ``progress`` rather than
        in a return value because the caller needs them most when this raises: a batch that
        failed half-way is recorded with what it had received by then."""
        events: list[NormalizedEvent] = []
        rejects: list[RejectedLine] = []
        input_lines = 0
        async for line_number, text in _nonempty_lines(lines):
            if input_lines >= self._limits.max_lines:
                progress.limit_hit = True
                break
            input_lines += 1
            outcome = (
                reader.read(text, started_at, self._limits.window)
                if reader
                else normalize_line(
                    text,
                    now=started_at,
                    limits=self._limits.parse,
                    window=self._limits.window,
                )
            )
            if outcome is None:  # Zeek TSV header, included in the input line budget
                continue
            progress.counts = _bump(progress.counts, received=1)
            if isinstance(outcome, Reject):
                rejects.append(RejectedLine(line_number, outcome))
            else:
                events.append(outcome)
                progress.hours.add(window_bucket(outcome.event_time, HOUR_SECONDS))
            if len(events) >= self._chunk_size or len(rejects) >= self._chunk_size:
                progress.counts = await self._flush(batch_id, events, rejects, progress.counts)
        progress.counts = await self._flush(batch_id, events, rejects, progress.counts)

    async def _flush(
        self,
        batch_id: UUID,
        events: list[NormalizedEvent],
        rejects: list[RejectedLine],
        counts: BatchCounts,
    ) -> BatchCounts:
        if events:
            unique = _dedupe(events)
            stored = await self._store.store_events(batch_id, unique, self._clock())
            counts = _bump(counts, stored=stored, duplicate=len(events) - stored)
            events.clear()
        if rejects:
            await self._store.store_rejects(batch_id, rejects)
            counts = _bump(counts, rejected=len(rejects))
            rejects.clear()
        return counts

    # ---------------------------------------------------------------- datasets
    def resolve(self, samples_dir: Path, dataset_id: str) -> ResolvedDataset:
        """Registry lookup with path confinement and checksum (T-1.6); raises RegistryError."""
        return resolve_dataset(samples_dir, load_registry(samples_dir), dataset_id)

    async def import_dataset(
        self,
        samples_dir: Path,
        dataset_id: str,
        *,
        source_label: str,
        batch_id: UUID | None = None,
        actor_user_id: UUID | None = None,
        actor_token_id: UUID | None = None,
    ) -> ImportedBatch:
        """Ingest a registered dataset. With ``batch_id`` (the async path) a batch row already
        exists; a registry failure then marks it failed instead of leaving it ``received``."""
        try:
            resolved = self.resolve(samples_dir, dataset_id)
        except RegistryError:
            if batch_id is not None:
                await self.abandon(batch_id)
            raise
        provenance = provenance_for(
            resolved, source_label, actor_user_id=actor_user_id, actor_token_id=actor_token_id
        )
        return await self.ingest(read_lines(resolved.path), provenance, batch_id=batch_id)


async def _nonempty_lines(
    lines: Iterable[Line] | AsyncIterable[Line],
) -> AsyncIterator[tuple[int, str]]:
    """Keep the physical line number for diagnostics when blank records are skipped."""
    async for number, raw in _numbered(lines):
        text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
        if text.strip():
            yield number, text


async def _numbered(
    lines: Iterable[Line] | AsyncIterable[Line],
) -> AsyncIterator[tuple[int, Line]]:
    """Number lines from either kind of source; file handles and lists stay supported."""
    number = 0
    if isinstance(lines, AsyncIterable):
        async for item in lines:
            number += 1
            yield number, item
    else:
        for item in lines:
            number += 1
            yield number, item


def provenance_for(
    resolved: ResolvedDataset,
    source_label: str,
    *,
    actor_user_id: UUID | None = None,
    actor_token_id: UUID | None = None,
) -> BatchProvenance:
    return BatchProvenance(
        source_type=SourceType(resolved.entry.format.removesuffix("_ndjson")),
        source_label=source_label,
        ingest_method=IngestMethod.registry_import,
        dataset_id=resolved.entry.id,
        dataset_licence=resolved.entry.licence,
        dataset_citation=resolved.entry.citation,
        actor_user_id=actor_user_id,
        actor_token_id=actor_token_id,
    )


def limits_from_settings(settings: Settings) -> IngestLimits:
    return IngestLimits(
        max_lines=settings.ingest_max_lines,
        parse=ParseLimits(
            max_line_bytes=settings.ingest_max_line_bytes,
            max_json_depth=settings.ingest_max_json_depth,
            max_keys_per_object=settings.ingest_max_keys_per_object,
        ),
        window=TimestampWindow(
            max_past=timedelta(days=settings.ingest_timestamp_max_past_days),
            max_future=timedelta(hours=settings.ingest_timestamp_max_future_hours),
        ),
    )


def _bump(
    counts: BatchCounts,
    *,
    received: int = 0,
    stored: int = 0,
    duplicate: int = 0,
    rejected: int = 0,
) -> BatchCounts:
    return BatchCounts(
        received=counts.received + received,
        stored=counts.stored + stored,
        duplicate=counts.duplicate + duplicate,
        rejected=counts.rejected + rejected,
    )


def _dedupe(events: list[NormalizedEvent]) -> list[NormalizedEvent]:
    """First occurrence wins within a chunk; the database handles everything else."""
    seen: set[bytes] = set()
    unique: list[NormalizedEvent] = []
    for event in events:
        if event.event_hash not in seen:
            seen.add(event.event_hash)
            unique.append(event)
    return unique
