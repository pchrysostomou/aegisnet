"""An accepted upload against a real PostgreSQL that cuts the connection in the middle, and the
worker's own way of finding it again (ADR-045)."""

from __future__ import annotations

import asyncio
import importlib
import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import dramatiq
import pytest
from dramatiq import Worker
from dramatiq.brokers.stub import StubBroker
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from aegisnet.adapters.db.engine import create_engine_for, create_job_engine, value_refused
from aegisnet.adapters.db.ingest_store import SqlIngestStore
from aegisnet.adapters.db.session import make_session_factory
from aegisnet.adapters.files.spool import Spool
from aegisnet.adapters.queue.names import DETECTION_QUEUE, IMPORT_UPLOAD_ACTOR, INGEST_QUEUE
from aegisnet.config import Settings, get_settings
from aegisnet.domain.enums import IngestMethod, IngestStatus, SourceType
from aegisnet.domain.ports import BatchCounts, BatchProvenance, ImportedBatch
from aegisnet.services.ingest_service import IngestService, limits_from_settings
from aegisnet.services.upload_service import UploadService
from tests.conftest import REPO_ROOT

pytestmark = [pytest.mark.db, pytest.mark.integration]

GOOD = (REPO_ROOT / "backend/tests/fixtures/eve/benign.ndjson").read_bytes().splitlines(True)
BODY = b"".join([b"not json\n", *GOOD])
WHOLE = BatchCounts(received=12, stored=11, duplicate=0, rejected=1)
SENSOR = BatchProvenance(SourceType.suricata_eve, "sensor", IngestMethod.api_ndjson)
END_WHOEVER_WAITS = """
    SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity
    WHERE datname = current_database() AND usename = current_user AND wait_event_type = 'Lock'
"""


@pytest.fixture(autouse=True)
async def clean_tables(migrator_engine: AsyncEngine) -> AsyncIterator[None]:
    async with migrator_engine.begin() as connection:
        for table in ("ingest_rejects", "events", "ingest_batches"):
            await connection.execute(text(f"DELETE FROM {table}"))  # noqa: S608 - fixed names
    yield


@pytest.fixture
async def job_engine(db_settings: Settings, app_engine: AsyncEngine) -> AsyncIterator[AsyncEngine]:
    """The worker's own engine, with its pool, because that is where a dead connection turns up."""
    engine = create_job_engine(db_settings)
    yield engine
    await engine.dispose()


async def _accept(spool: Spool, ingest: IngestService) -> tuple[UUID, str]:
    async def chunks() -> AsyncIterator[bytes]:
        yield BODY

    name = spool.new_name()
    await spool.write(name, chunks(), max_bytes=1 << 20)
    return await ingest.open_batch(SENSOR, spool.batch_of(name)), name


@pytest.mark.parametrize(
    ("statement", "refused"),
    [
        ("SELECT 1099511627776::bigint::int", True),
        ('SELECT cast(\'{"a": "\\u0000"}\' AS jsonb)', True),
        ("SELECT pg_terminate_backend(pg_backend_pid())", False),
        ("SELECT pg_sleep(30)", False),  # the statement timeout ends it
        ("SELECT * FROM a_table_of_another_version", False),
        ("SELECT 'a label of another version'::event_type", False),
    ],
)
async def test_a_value_that_is_refused_is_told_from_every_other_error(
    db_settings: Settings, migrated: object, statement: str, refused: bool
) -> None:
    engine = create_engine_for(db_settings.database_url, statement_timeout_ms=50)
    try:
        with pytest.raises(DBAPIError) as raised:
            async with engine.connect() as connection:
                await connection.exec_driver_sql(statement)
        assert value_refused(raised.value) is refused
    finally:
        await engine.dispose()


async def test_an_import_whose_connection_is_cut_is_finished_the_second_time(
    db_settings: Settings,
    job_engine: AsyncEngine,
    app_engine: AsyncEngine,
    migrator_engine: AsyncEngine,
    tmp_path: Path,
) -> None:
    ingest = IngestService(
        SqlIngestStore(make_session_factory(job_engine)),
        limits_from_settings(db_settings),
        chunk_size=4,
    )
    spool = Spool(tmp_path)
    uploads = UploadService(spool, ingest)
    batch_id, name = await _accept(spool, ingest)
    done: list[ImportedBatch] = []

    async def then(batch: ImportedBatch) -> None:
        done.append(batch)

    # The first chunk's statement waits behind this lock, and there its connection is ended.
    async with migrator_engine.begin() as owner:
        await owner.execute(text("LOCK TABLE events IN ACCESS EXCLUSIVE MODE"))
        running = asyncio.create_task(uploads.finish(batch_id, name, then))
        async with asyncio.timeout(20), app_engine.connect() as other:
            ended = 0
            while not ended:
                await asyncio.sleep(0.05)
                ended = (await other.execute(text(END_WHOEVER_WAITS))).scalar_one()
                await other.rollback()
        with pytest.raises(DBAPIError) as lost:
            await running
    assert not value_refused(lost.value), repr(lost.value.orig)
    half = await ingest.get_batch(batch_id)
    assert half is not None and half.status is IngestStatus.normalizing and not done
    assert [entry for entry, _ in spool.waiting()] == [name]

    await uploads.finish(batch_id, name, then)
    [finished] = done
    assert finished.status is IngestStatus.complete and finished.counts == WHOLE
    assert spool.waiting() == []


async def test_a_batch_that_is_read_twice_counts_as_if_it_had_been_read_once(
    db_settings: Settings, app_engine: AsyncEngine, tmp_path: Path
) -> None:
    """The worker was killed after the last line and before the file was removed."""
    ingest = IngestService(
        SqlIngestStore(make_session_factory(app_engine)), limits_from_settings(db_settings)
    )
    spool = Spool(tmp_path)
    batch_id, name = await _accept(spool, ingest)
    for _ in range(2):
        summary = await ingest.ingest(spool.lines(name), batch_id=batch_id, lines_are_kept=True)
        assert summary.counts == WHOLE and summary.status is IngestStatus.complete
    refused = await ingest.list_rejects(batch_id)
    assert [row.line_number for row in refused.items] == [1]
    # Another batch with the same lines brings nothing, however often it is read.
    other, again = await _accept(spool, ingest)
    for _ in range(2):
        summary = await ingest.ingest(spool.lines(again), batch_id=other, lines_are_kept=True)
        assert summary.counts == BatchCounts(received=12, stored=0, duplicate=11, rejected=1)


async def test_the_worker_finds_an_upload_that_the_queue_has_forgotten(
    db_settings: Settings,
    app_engine: AsyncEngine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Redis keeps nothing on disk. After it has been restarted there is a file in the spool and
    a batch that says ``received``, and no message about either."""
    monkeypatch.setenv("SPOOL_DIR", str(tmp_path))
    get_settings.cache_clear()
    previous = dramatiq.get_broker()
    broker = StubBroker()
    dramatiq.set_broker(broker)
    ingest = IngestService(
        SqlIngestStore(make_session_factory(app_engine)), limits_from_settings(db_settings)
    )
    spool = Spool(tmp_path)
    try:
        from aegisnet.workers import actors

        if IMPORT_UPLOAD_ACTOR not in broker.get_declared_actors():
            actors = importlib.reload(actors)
        batch_id, name = await _accept(spool, ingest)
        broken_off = await SqlIngestStore(make_session_factory(app_engine)).open_batch(
            SENSOR, datetime.now(UTC) - timedelta(days=1)
        )
        assert await actors.run_resume_uploads() == 0, "the first message may still be on its way"
        an_hour_ago = spool.waiting()[0][1].timestamp() - 3600
        os.utime(spool.open(name), (an_hour_ago, an_hour_ago))
        assert await actors.run_resume_uploads() == 1
        assert await actors.run_resume_uploads() == 0, "it has just been handed over"

        worker = Worker(broker, queues={INGEST_QUEUE}, worker_timeout=100, worker_threads=1)
        worker.start()
        try:
            await asyncio.to_thread(broker.join, INGEST_QUEUE)
            await asyncio.to_thread(worker.join)
        finally:
            await asyncio.to_thread(worker.stop)
        assert broker.queues[DETECTION_QUEUE].qsize() == 1
    finally:
        dramatiq.set_broker(previous)
        get_settings.cache_clear()
    summary = await ingest.get_batch(batch_id)
    assert summary is not None
    assert summary.status is IngestStatus.complete and summary.counts == WHOLE
    assert spool.waiting() == []
    closed = await ingest.get_batch(broken_off)
    assert closed is not None and closed.status is IngestStatus.failed, "it never had a file"
