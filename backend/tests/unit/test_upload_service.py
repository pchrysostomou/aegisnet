"""An upload that was accepted is imported, whatever stops on the way (ADR-045)."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from aegisnet.adapters.db.engine import DatabaseUnreachableError
from aegisnet.adapters.files.spool import Spool, UnknownSpoolError
from aegisnet.domain.enums import IngestMethod, IngestStatus, SourceType
from aegisnet.domain.models import NormalizedEvent
from aegisnet.domain.ports import BatchCounts, BatchProvenance, ImportedBatch
from aegisnet.services.ingest_service import IngestService, limits_from_settings
from aegisnet.services.upload_service import UploadService
from tests.conftest import REPO_ROOT, make_settings
from tests.fakes import FakeIngestStore

pytestmark = pytest.mark.unit

NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)
SENSOR = BatchProvenance(SourceType.suricata_eve, "sensor", IngestMethod.api_ndjson)
GOOD = (REPO_ROOT / "backend/tests/fixtures/eve/benign.ndjson").read_bytes().splitlines(True)
BODY = b"".join([b"not json\n", *GOOD])
WHOLE = BatchCounts(received=12, stored=11, duplicate=0, rejected=1)


class Interrupted(FakeIngestStore):
    """The database answers ``chunks`` times and is away from then on, until it is called back."""

    def __init__(self, chunks: int) -> None:
        super().__init__()
        self.chunks_left: int | None = chunks

    def _answer(self) -> None:
        if self.chunks_left == 0:
            raise DatabaseUnreachableError("PostgreSQL cannot be reached (OSError).")

    async def store_events(
        self, batch_id: UUID, events: list[NormalizedEvent], ingested_at: datetime
    ) -> int:
        self._answer()
        if self.chunks_left:
            self.chunks_left -= 1
        return await super().store_events(batch_id, events, ingested_at)

    async def finish_batch(self, *args: object) -> None:  # type: ignore[override]
        self._answer()
        await super().finish_batch(*args)  # type: ignore[arg-type]


class Site:
    """One spool, one store, and the list of what the worker did after each import."""

    def __init__(self, tmp_path: Path, store: FakeIngestStore) -> None:
        self.now = NOW
        self.store = store
        self.spool = Spool(tmp_path / "spool")
        ingest = IngestService(
            store, limits_from_settings(make_settings()), clock=lambda: self.now, chunk_size=4
        )
        self.ingest = ingest
        self.uploads = UploadService(self.spool, ingest, clock=lambda: self.now)
        self.followed_by: list[ImportedBatch] = []

    async def accept(self, body: bytes = BODY) -> tuple[UUID, str]:
        async def chunks() -> AsyncIterator[bytes]:
            yield body

        name = self.spool.new_name()
        await self.spool.write(name, chunks(), max_bytes=1 << 20)
        self.lay(name, self.now)
        return await self.ingest.open_batch(SENSOR, self.spool.batch_of(name)), name

    def lay(self, name: str, since: datetime) -> None:
        os.utime(self.spool.open(name), (since.timestamp(), since.timestamp()))

    async def then(self, batch: ImportedBatch) -> None:
        self.followed_by.append(batch)

    def status(self, batch_id: UUID) -> object:
        return self.store.batches[batch_id]["status"]

    def waiting(self) -> list[str]:
        return [name for name, _ in self.spool.waiting()]


async def test_the_file_goes_when_the_batch_is_finished(tmp_path: Path) -> None:
    site = Site(tmp_path, FakeIngestStore())
    batch_id, name = await site.accept()
    done = await site.uploads.finish(batch_id, name, site.then)
    assert done is not None and site.followed_by == [done]
    assert done.status is IngestStatus.complete and done.counts == WHOLE
    assert site.waiting() == []


async def test_an_import_that_loses_the_database_is_finished_later(tmp_path: Path) -> None:
    """The batch ends up saying what one uninterrupted import would have said: nothing counted
    as a duplicate of itself, and no refused line noted twice."""
    store = Interrupted(chunks=2)
    site = Site(tmp_path, store)
    batch_id, name = await site.accept()
    with pytest.raises(DatabaseUnreachableError):
        await site.uploads.finish(batch_id, name, site.then)
    assert site.waiting() == [name] and site.followed_by == []
    assert site.status(batch_id) is IngestStatus.normalizing, "it is not over"
    assert len(store.events) == 8

    store.chunks_left = None
    done = await site.uploads.finish(batch_id, name, site.then)
    assert done is not None and done.counts == WHOLE and done.status is IngestStatus.complete
    assert site.followed_by == [done] and site.waiting() == []
    assert len(store.events) == 11 and len(store.rejects) == 1


async def test_a_repeated_line_is_a_duplicate_however_often_the_import_starts(
    tmp_path: Path,
) -> None:
    store = Interrupted(chunks=1)
    site = Site(tmp_path, store)
    batch_id, name = await site.accept(b"".join(GOOD[:6] * 2))
    with pytest.raises(DatabaseUnreachableError):
        await site.uploads.finish(batch_id, name, site.then)
    store.chunks_left = None
    done = await site.uploads.finish(batch_id, name, site.then)
    assert done is not None and done.counts == BatchCounts(received=12, stored=6, duplicate=6)


async def test_the_file_waits_until_the_sweeps_are_queued(tmp_path: Path) -> None:
    """The events are stored by then, but no rule would look at the hours they fall in."""
    site = Site(tmp_path, FakeIngestStore())
    batch_id, name = await site.accept()

    async def no_queue(_: ImportedBatch) -> None:
        raise ConnectionError("Redis is away")

    with pytest.raises(ConnectionError):
        await site.uploads.finish(batch_id, name, no_queue)
    assert site.waiting() == [name] and site.status(batch_id) is IngestStatus.complete
    done = await site.uploads.finish(batch_id, name, site.then)
    assert done is not None and done.counts == WHOLE and done.hours
    assert site.waiting() == []


async def test_what_would_fail_the_same_way_again_is_not_kept(tmp_path: Path) -> None:
    store = FakeIngestStore()
    store.fail_on_store = True
    site = Site(tmp_path, store)
    batch_id, name = await site.accept()
    with pytest.raises(RuntimeError, match="storage unavailable"):
        await site.uploads.finish(batch_id, name, site.then)
    assert site.status(batch_id) is IngestStatus.failed and site.waiting() == []


async def test_a_second_message_changes_nothing(tmp_path: Path) -> None:
    """The queue may deliver twice, and an upload can be handed over again while it is imported."""
    site = Site(tmp_path, FakeIngestStore())
    batch_id, name = await site.accept()
    with site.spool.claim(name):
        assert await site.uploads.finish(batch_id, name, site.then) is None
    assert site.status(batch_id) is IngestStatus.received and site.waiting() == [name]
    done = await site.uploads.finish(batch_id, name, site.then)
    assert await site.uploads.finish(batch_id, name, site.then) is None
    assert site.followed_by == [done] and site.status(batch_id) is IngestStatus.complete


async def test_a_batch_whose_file_is_gone_does_not_stay_open(tmp_path: Path) -> None:
    site = Site(tmp_path, FakeIngestStore())
    batch_id, name = await site.accept()
    site.spool.remove(name)
    assert await site.uploads.finish(batch_id, name, site.then) is None
    assert site.status(batch_id) is IngestStatus.failed and site.followed_by == []
    assert await site.uploads.finish(uuid4(), name, site.then) is None, "nor does it need one"


async def test_only_what_has_waited_too_long_is_handed_over_again(tmp_path: Path) -> None:
    site = Site(tmp_path, FakeIngestStore())
    assert await site.uploads.overdue() == [], "there may not even be a directory yet"
    old, old_name = await site.accept()
    site.now += timedelta(minutes=4)
    _, _ = await site.accept()
    assert await site.uploads.overdue() == []
    site.now += timedelta(minutes=1)
    [(batch, name)] = await site.uploads.overdue()
    assert (batch.batch_id, name, batch.source_label) == (old, old_name, "sensor")


async def test_a_file_that_no_batch_claims_is_removed_after_a_day(tmp_path: Path) -> None:
    """Its request ended before the batch was opened, so nobody was told that it was accepted.
    Until then it can be a body that is still arriving."""
    site = Site(tmp_path, FakeIngestStore())
    batch_id, name = await site.accept()
    del site.store.batches[batch_id]
    site.now += timedelta(days=1)
    assert await site.uploads.overdue() == [] and site.waiting() == [name]
    site.now += timedelta(seconds=1)
    assert await site.uploads.overdue() == [] and site.waiting() == []
    with pytest.raises(UnknownSpoolError):
        site.spool.open(name)
