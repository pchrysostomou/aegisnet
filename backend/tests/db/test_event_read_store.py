"""The SQL event read store and batch listing against PostgreSQL 16."""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from uuid import uuid4

import pytest
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncEngine

from aegisnet.adapters.db.asset_store import SqlAssetStore
from aegisnet.adapters.db.event_read_store import SqlEventReadStore
from aegisnet.adapters.db.ingest_store import SqlIngestStore
from aegisnet.adapters.db.session import make_session_factory
from aegisnet.domain.assets import AssetSpec
from aegisnet.domain.enums import EventType, IngestMethod, IngestStatus, RejectReason, SourceType
from aegisnet.domain.ports import BatchFilter, BatchProvenance, EventQuery
from aegisnet.services.asset_service import AssetService
from aegisnet.services.event_read_service import EventReadService
from aegisnet.services.ingest_service import IngestService, limits_from_settings
from tests.conftest import REPO_ROOT

pytestmark = [pytest.mark.db, pytest.mark.integration]

FIXTURES = REPO_ROOT / "backend" / "tests" / "fixtures" / "eve"
NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)
WINDOW = (datetime(2026, 9, 1, tzinfo=UTC), datetime(2026, 9, 2, tzinfo=UTC))
PROVENANCE = BatchProvenance(
    source_type=SourceType.suricata_eve,
    source_label="read-suite",
    ingest_method=IngestMethod.api_ndjson,
)


@pytest.fixture(autouse=True)
async def clean_tables(migrator_engine: AsyncEngine) -> AsyncIterator[None]:
    async with migrator_engine.begin() as connection:
        for table in ("ingest_rejects", "events", "ingest_batches", "asset_networks", "assets"):
            await connection.execute(text(f"DELETE FROM {table}"))  # noqa: S608 - literal names
    yield


@pytest.fixture
async def loaded(app_engine: AsyncEngine, db_settings: object) -> tuple[IngestService, list[str]]:
    """Benign and hostile fixtures ingested as two batches."""
    sessions = make_session_factory(app_engine)
    ticks = iter(NOW + timedelta(seconds=i) for i in range(1000))  # distinct started_at per batch
    ingest = IngestService(
        SqlIngestStore(sessions),
        limits_from_settings(db_settings),  # type: ignore[arg-type]
        clock=lambda: next(ticks),
    )
    benign = (FIXTURES / "benign.ndjson").read_text(encoding="utf-8").splitlines()
    hostile = (FIXTURES / "hostile.ndjson").read_text(encoding="utf-8").splitlines()
    await ingest.ingest(benign, PROVENANCE)
    await ingest.ingest(
        hostile, BatchProvenance(SourceType.suricata_eve, "hostile", IngestMethod.api_ndjson)
    )
    return ingest, benign


@pytest.fixture
def events(app_engine: AsyncEngine) -> EventReadService:
    return EventReadService(SqlEventReadStore(make_session_factory(app_engine)))


def _query(**overrides: object) -> EventQuery:
    base: dict[str, object] = {"time_from": WINDOW[0], "time_to": WINDOW[1]}
    return EventQuery(**{**base, **overrides})  # type: ignore[arg-type]


@contextmanager
def _questions(engine: AsyncEngine) -> Iterator[list[str]]:
    """What PostgreSQL is asked in the meantime, word for word."""
    asked: list[str] = []

    def note(*call: object) -> None:
        asked.append(str(call[2]))

    event.listen(engine.sync_engine, "before_cursor_execute", note)
    try:
        yield asked
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", note)


async def test_window_and_type_filters(loaded: object, events: EventReadService) -> None:
    page = await events.query(_query(limit=200))
    assert len(page.items) == 13 and page.next_cursor is None  # 11 benign + 2 hostile-but-valid
    assert [row.event_time for row in page.items] == sorted(
        (row.event_time for row in page.items), reverse=True
    )
    dns = await events.query(_query(event_types=(EventType.dns,)))
    assert {row.event_type for row in dns.items} == {EventType.dns} and len(dns.items) == 4
    assert all(row.payload is None for row in dns.items)
    outside = await events.query(_query(time_from=WINDOW[1], time_to=WINDOW[1] + timedelta(days=1)))
    assert outside.items == ()


async def test_address_port_flow_and_batch_filters(
    loaded: tuple[IngestService, list[str]], events: EventReadService
) -> None:
    ingest, _ = loaded
    by_cidr = await events.query(_query(src_ip=ip_network("10.10.0.0/24"), dest_ports=(53,)))
    assert {row.dest_port for row in by_cidr.items} == {53}
    assert all(row.src_ip in ip_network("10.10.0.0/24") for row in by_cidr.items)  # type: ignore[operator]
    exact = await events.query(
        _query(dest_ip=ip_address("203.0.113.10"), event_types=(EventType.alert,))
    )
    assert len(exact.items) == 1 and exact.items[0].sig_signature_id == 9000001
    flow = await events.query(_query(flow_id=2222222222222222))
    assert len(flow.items) == 2
    batches = await ingest.list_batches(BatchFilter(source_label="hostile"))
    (hostile_batch,) = batches.items
    assert len((await events.query(_query(batch_id=hostile_batch.batch_id))).items) == 2


async def test_asset_filter_uses_the_assets_networks(
    loaded: object, events: EventReadService, app_engine: AsyncEngine
) -> None:
    assets = AssetService(SqlAssetStore(make_session_factory(app_engine)))
    asset = await assets.create(
        AssetSpec.model_validate(
            {
                "hostname": "ws-11.lab.example.test",
                "environment": "lab",
                "networks": [{"cidr": "10.10.0.11/32"}],
            }
        )
    )
    page = await events.query(_query(asset_id=asset.id, limit=200))
    assert page.items, "ws-11 appears as a source in the fixtures"
    assert all(ip_address("10.10.0.11") in (row.src_ip, row.dest_ip) for row in page.items)
    assert (await events.query(_query(asset_id=uuid4()))).items == ()


async def test_a_question_about_an_asset_names_its_addresses(
    loaded: object, events: EventReadService, app_engine: AsyncEngine
) -> None:
    """PostgreSQL finds the events of an address in an index if the address stands in the question.
    Compared with the table of networks, it read every event of the window. In a house with twenty
    devices a month of one of them took longer than a question may, and was always a 503."""
    assets = AssetService(SqlAssetStore(make_session_factory(app_engine)))
    cidrs = ("10.10.0.11/32", "203.0.113.0/28", "2001:db8::/64")
    asset = await assets.create(
        AssetSpec.model_validate({"environment": "lab", "networks": [{"cidr": c} for c in cidrs]})
    )
    everything = (await events.query(_query(limit=200))).items
    expected = [
        row.id
        for row in everything
        if any(end in ip_network(c) for end in (row.src_ip, row.dest_ip) if end for c in cidrs)
    ]
    assert 0 < len(expected) < len(everything)

    with _questions(app_engine) as asked:
        page = await events.query(_query(asset_id=asset.id, limit=200))
        stats = await events.stats(_query(asset_id=asset.id))
    assert [row.id for row in page.items] == expected and stats.total == len(expected)
    about_events = [question for question in asked if "FROM events" in question]
    assert len(about_events) == 2
    for question in about_events:
        assert "asset_networks" not in question
        for end in ("events.src_ip", "events.dest_ip"):
            assert question.count(f"{end} = ") == 1 and question.count(f"{end} <<= ") == 2

    nowhere = await assets.create(AssetSpec.model_validate({"environment": "lab", "networks": []}))
    assert (await events.query(_query(asset_id=nowhere.id))).items == ()
    assert (await events.stats(_query(asset_id=nowhere.id))).total == 0


async def test_keyset_pagination_walks_every_row_once(
    loaded: object, events: EventReadService
) -> None:
    seen: list[object] = []
    cursor: str | None = None
    pages = 0
    while True:
        page = await events.query(_query(limit=4, cursor=cursor))
        seen.extend(row.id for row in page.items)
        pages += 1
        if page.next_cursor is None:
            break
        cursor = page.next_cursor
    assert pages == 4 and len(seen) == 13 and len(set(seen)) == 13


async def test_payload_is_read_only_when_requested(
    loaded: object, events: EventReadService
) -> None:
    alert = (await events.query(_query(event_types=(EventType.alert,)))).items[0]
    with_payload = await events.get(alert.id, include_payload=True)
    assert with_payload.payload is not None and with_payload.payload["alert"]["gid"] == 1
    assert (await events.get(alert.id, include_payload=False)).payload is None
    page = await events.query(_query(event_types=(EventType.alert,), include_payload=True))
    assert page.items[0].payload == with_payload.payload


async def test_stats_count_by_type_and_hour(loaded: object, events: EventReadService) -> None:
    """Two hours, not one: the benign fixture's flow began at 09:59:30 and was emitted at
    10:00:04, and since ADR-022 an event is filed under the instant the conversation started.
    A flow that crosses an hour boundary belongs to the hour it began in."""
    stats = await events.stats(_query())
    assert stats.total == 13
    assert dict(stats.by_type)["dns"] == 4 and dict(stats.by_type)["alert"] == 1
    assert [moment.hour for moment, _ in stats.by_hour] == [9, 10]
    assert [count for _, count in stats.by_hour] == [1, 12]
    assert (await events.stats(_query(event_types=(EventType.ssh,)))).total == 1


async def test_a_type_that_goes_on_for_hours_is_counted_in_all_of_them(
    loaded: tuple[IngestService, list[str]], events: EventReadService
) -> None:
    """The answer has one row for each hour of each type, and the types have to add theirs up."""
    ingest, benign = loaded
    later = [line.replace("T10:", "T15:").replace("T09:", "T14:") for line in benign]
    await ingest.ingest(later, PROVENANCE)
    stats = await events.stats(_query())
    assert stats.total == 24
    assert dict(stats.by_type)["dns"] == 7 and dict(stats.by_type)["alert"] == 2
    assert [(moment.hour, count) for moment, count in stats.by_hour] == [
        (9, 1),
        (10, 12),
        (14, 1),
        (15, 10),
    ]


async def test_the_statistics_are_one_question_that_an_index_answers(
    loaded: object, events: EventReadService, app_engine: AsyncEngine
) -> None:
    """The index begins with the type, so the question has to name the types, and it holds only
    the type and the time. A month of a house with twenty devices is 4.5 million events: read from
    the table they took longer than a question may, and the answer was always a 503."""
    with _questions(app_engine) as asked:
        everything = await events.stats(_query())
    (question,) = asked
    assert set(re.findall(r"events\.(\w+)", question)) == {"event_type", "event_time"}
    assert "events.event_type IN" in question
    assert [name for name, _ in everything.by_type] == [kind.value for kind in EventType]


async def test_postgresql_goes_over_new_events_long_before_a_fifth_of_the_table_is_new(
    app_engine: AsyncEngine,
) -> None:
    """Of an event over which it has not gone, the index alone cannot say whether it may be counted.
    PostgreSQL waits for a fifth of the table by itself, which in a house with twenty devices is six
    days. The statistics read those from the table, and right after a reboot that took longer than
    a question may."""
    question = text("SELECT reloptions FROM pg_class WHERE oid = 'events'::regclass")
    async with app_engine.connect() as connection:
        options = (await connection.execute(question)).scalar_one()
    assert dict(option.split("=") for option in options or ()) == {
        "autovacuum_vacuum_insert_scale_factor": "0",
        "autovacuum_vacuum_insert_threshold": "50000",
    }


async def test_batches_and_rejects_are_listed_with_cursors(
    loaded: tuple[IngestService, list[str]],
) -> None:
    ingest, _ = loaded
    page = await ingest.list_batches(BatchFilter(limit=1))
    assert len(page.items) == 1 and page.next_cursor is not None
    assert page.items[0].source_label == "hostile"  # newest first
    rest = await ingest.list_batches(BatchFilter(limit=1, cursor=page.next_cursor))
    assert rest.items[0].source_label == "read-suite" and rest.next_cursor is None
    assert (await ingest.list_batches(BatchFilter(status=IngestStatus.failed))).items == ()

    hostile = page.items[0]
    first = await ingest.list_rejects(hostile.batch_id, limit=4)
    assert [row.line_number for row in first.items] == [3, 4, 5, 6]
    assert first.items[0].reason is RejectReason.missing_required
    assert first.next_cursor is not None
    second = await ingest.list_rejects(hostile.batch_id, limit=10, cursor=first.next_cursor)
    assert [row.line_number for row in second.items] == [7, 8, 9, 10, 11, 12]
    assert second.next_cursor is None
