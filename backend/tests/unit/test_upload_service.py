"""An upload that was accepted is imported, whatever stops on the way (ADR-045)."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from sqlalchemy.exc import DBAPIError

from aegisnet.adapters.db.engine import DatabaseUnreachableError, sqlstate_of
from aegisnet.adapters.files.spool import Spool, UnknownSpoolError
from aegisnet.domain.enums import IngestMethod, IngestStatus, SourceType
from aegisnet.domain.models import NormalizedEvent
from aegisnet.domain.ports import BatchCounts, BatchProvenance, ImportedBatch
from aegisnet.services.ingest_service import (
    IngestLimitExceededError,
    IngestService,
    limits_from_settings,
)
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


class Refusing(FakeIngestStore):
    """The database refuses every line with ``error``, until that is taken away."""

    def __init__(self, error: Exception) -> None:
        super().__init__()
        self.error: Exception | None = error

    async def store_events(
        self, batch_id: UUID, events: list[NormalizedEvent], ingested_at: datetime
    ) -> int:
        if self.error is not None:
            raise self.error
        return await super().store_events(batch_id, events, ingested_at)


def refusal(sqlstate: str) -> DBAPIError:
    said = Exception("what PostgreSQL said")
    said.sqlstate = sqlstate  # type: ignore[attr-defined]
    return DBAPIError("INSERT INTO events ...", {}, said)


class Site:
    """One spool, one store, and the list of what the worker did after each import."""

    def __init__(self, tmp_path: Path, store: FakeIngestStore, **settings: object) -> None:
        self.now = NOW
        self.store = store
        self.spool = Spool(tmp_path / "spool")
        limits = limits_from_settings(make_settings(**settings))
        ingest = IngestService(store, limits, clock=lambda: self.now, chunk_size=4)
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


@pytest.mark.parametrize("sqlstate", ["22003", "22021", "23514"])
async def test_a_file_that_is_itself_at_fault_is_not_kept(tmp_path: Path, sqlstate: str) -> None:
    """A number that does not fit, a character that a text may not have, a constraint. Reading a
    line should have caught all three, and the same line would fail the same way again."""
    site = Site(tmp_path, Refusing(refusal(sqlstate)))
    batch_id, name = await site.accept()
    with pytest.raises(DBAPIError):
        await site.uploads.finish(batch_id, name, site.then)
    assert site.status(batch_id) is IngestStatus.failed and site.waiting() == []


async def test_a_file_with_too_many_lines_is_not_kept(tmp_path: Path) -> None:
    site = Site(tmp_path, FakeIngestStore(), ingest_max_lines=11)
    batch_id, name = await site.accept()
    with pytest.raises(IngestLimitExceededError):
        await site.uploads.finish(batch_id, name, site.then)
    assert site.status(batch_id) is IngestStatus.failed and site.waiting() == []


@pytest.mark.parametrize(
    "error",
    [
        pytest.param(refusal("53100"), id="its disk is full"),
        pytest.param(refusal("53200"), id="it is out of memory"),
        pytest.param(refusal("28P01"), id="its password was changed"),
        pytest.param(refusal("42703"), id="its tables are of another version"),
        pytest.param(refusal("57014"), id="something else kept it waiting for too long"),
        pytest.param(refusal("40P01"), id="a deadlock"),
        pytest.param(RuntimeError("a mistake of our own"), id="a mistake of our own"),
    ],
)
async def test_whatever_else_stops_an_import_leaves_the_file(
    tmp_path: Path, error: Exception, caplog: pytest.LogCaptureFixture
) -> None:
    """It is the only copy, and none of these is about what is in it."""
    store = Refusing(error)
    site = Site(tmp_path, store)
    batch_id, name = await site.accept()
    with pytest.raises(type(error)), caplog.at_level("WARNING"):
        await site.uploads.finish(batch_id, name, site.then)
    assert site.status(batch_id) is IngestStatus.normalizing and site.waiting() == [name]
    [kept] = [record for record in caplog.records if record.getMessage() == "upload_kept"]
    assert kept.__dict__["sqlstate"] == sqlstate_of(error)

    store.error = None
    site.now += timedelta(minutes=5)
    [(batch, again)] = await site.uploads.overdue()
    done = await site.uploads.finish(batch.batch_id, again, site.then)
    assert done is not None and done.counts == WHOLE and site.waiting() == []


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


async def test_a_batch_that_nobody_can_finish_is_closed_after_a_day(tmp_path: Path) -> None:
    """The database went away between opening it and saying that it was not accepted, so nobody
    could close it. One that still has its file is only late."""
    site = Site(tmp_path, FakeIngestStore())
    lost, name = await site.accept()
    site.spool.remove(name)
    cut_off = await site.ingest.open_batch(SENSOR)
    await site.store.mark_normalizing(cut_off, site.now)
    late, _ = await site.accept()
    site.now += timedelta(hours=23)
    young = await site.ingest.open_batch(SENSOR)
    assert await site.uploads.close_forgotten() == []

    site.now += timedelta(hours=1)
    assert set(await site.uploads.close_forgotten()) == {lost, cut_off}
    assert site.status(lost) is site.status(cut_off) is IngestStatus.failed
    assert site.status(late) is site.status(young) is IngestStatus.received
    assert await site.uploads.close_forgotten() == []


async def test_an_import_that_begins_or_ends_meanwhile_is_not_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The worker does two things at once. An import that had waited for days can be running
    while the other thread looks for forgotten ones, or can begin a moment after that, or can end
    and remove its file just before that one looks for it."""
    site = Site(tmp_path, FakeIngestStore())
    running, beginning, ending = [await site.ingest.open_batch(SENSOR) for _ in range(3)]
    site.now += timedelta(days=2)
    await site.store.mark_normalizing(running, site.now)

    def meanwhile(batch_id: UUID) -> bool:
        status = IngestStatus.complete if batch_id == ending else IngestStatus.normalizing
        site.store.batches[batch_id].update(status=status, updated_at=site.now)
        return False

    monkeypatch.setattr(site.spool, "holds", meanwhile)
    assert await site.uploads.close_forgotten() == []
    assert site.status(running) is site.status(beginning) is IngestStatus.normalizing
    assert site.status(ending) is IngestStatus.complete
