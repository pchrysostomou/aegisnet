"""Names and first contacts from the stored events, against PostgreSQL 16 (ADR-049)."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncEngine

from aegisnet.adapters.db.address_book import SqlAddressBook
from aegisnet.adapters.db.asset_store import SqlAssetStore
from aegisnet.adapters.db.detection_store import SqlAlertStore, SqlRuleStore
from aegisnet.adapters.db.ingest_store import SqlIngestStore
from aegisnet.adapters.db.retention_store import SqlRetentionStore
from aegisnet.adapters.db.session import make_session_factory
from aegisnet.config import Settings
from aegisnet.domain.assets import AssetSpec
from aegisnet.domain.enums import EntityType, IngestMethod, NameSource, SampleRole, SourceType
from aegisnet.domain.ports import BatchProvenance, FirstContact, NameSeen, NewAlert, Service
from aegisnet.domain.retention import EVENTS
from aegisnet.services.asset_service import AssetService
from aegisnet.services.ingest_service import IngestService, limits_from_settings

pytestmark = [pytest.mark.db, pytest.mark.integration]

T0 = datetime(2026, 9, 5, 9, 0, tzinfo=UTC)
MINUTE = timedelta(minutes=1)
PLUG, PHONE, ROUTER = "10.10.0.42", "10.10.0.7", "10.10.0.1"
CLOUD, CLOUD6 = "203.0.113.55", "2001:db8::7"
PROVENANCE = BatchProvenance(SourceType.suricata_eve, "names", IngestMethod.api_ndjson)
SERVICE = Service(PLUG, "203.0.113.0/24", 443)


@pytest.fixture(autouse=True)
async def clean_tables(migrator_engine: AsyncEngine) -> AsyncIterator[None]:
    async with migrator_engine.begin() as connection:
        for table in (
            *("alerts", "ingest_rejects", "events", "ingest_batches"),
            *("asset_networks", "assets"),
        ):
            await connection.execute(text(f"DELETE FROM {table}"))  # noqa: S608 - fixed names
    yield


class Records:
    """The records of a sensor, minute by minute, and what the book reads out of them."""

    def __init__(self, engine: AsyncEngine, settings: Settings) -> None:
        self.sessions = sessions = make_session_factory(engine)
        self.book = SqlAddressBook(sessions)
        self.assets = SqlAssetStore(sessions)
        self.ingest = IngestService(SqlIngestStore(sessions), limits_from_settings(settings))
        self.lines: list[str] = []

    def record(
        self, kind: str, src: str, dest: str, *, at: datetime = T0, port: int = 443, **more: Any
    ) -> None:
        body: dict[str, Any] = {
            "timestamp": at.strftime("%Y-%m-%dT%H:%M:%S.%f+0000"),
            "flow_id": 1_000_000 + len(self.lines),
            "event_type": kind,
            "src_ip": src,
            "src_port": 50_000,
            "dest_ip": dest,
            "dest_port": port,
            "proto": "TCP",
        }
        self.lines.append(json.dumps(body | more))

    def flow(self, src: str, dest: str, *, at: datetime, port: int = 443) -> None:
        self.record(
            "flow",
            src,
            dest,
            at=at,
            port=port,
            flow={"bytes_toserver": 60, "bytes_toclient": 60, "start": at.isoformat()},
        )

    def answer(self, name: str, *addresses: str, src: str, dest: str, at: datetime = T0) -> None:
        kinds = [("AAAA" if ":" in address else "A", address) for address in addresses]
        answers = [{"rrname": name, "rrtype": kind, "ttl": 60, "rdata": a} for kind, a in kinds]
        dns = {"version": 2, "type": "answer", "id": 7, "rrname": name, "rrtype": kinds[0][0]}
        self.record(
            "dns", src, dest, at=at, port=53, dns=dns | {"rcode": "NOERROR", "answers": answers}
        )

    async def alert(self, at: datetime, dest: str) -> None:
        """An alert that points at the event of that moment."""
        await SqlRuleStore(self.sessions).upsert(
            rule_id="D-001",
            name="port scan",
            version=1,
            base_severity=3,
            window_seconds=600,
            params={},
            description="test",
            mitre_hint=None,
            now=T0,
        )
        async with self.sessions() as session:
            event = await session.scalar(
                text(
                    "SELECT id FROM events WHERE event_time = :at AND dest_ip = CAST(:to AS inet)"
                ),
                {"at": at, "to": dest},
            )
        alert = NewAlert(
            rule_id="D-001",
            rule_version=1,
            dedup_key=f"D-001:{at.isoformat()}:{dest}",
            severity=3,
            confidence=0.8,
            severity_rationale={"result": 3},
            entity_type=EntityType.src_ip,
            entity_value=PLUG,
            first_seen=at,
            last_seen=at,
            evidence={},
            event_count=1,
            samples=((event, SampleRole.first),),
            assets=(),
        )
        await SqlAlertStore(self.sessions).create_many([alert], T0)

    async def names(self, *addresses: str, device: str | None = PLUG) -> set[NameSeen]:
        done = await self.ingest.ingest(self.lines, PROVENANCE)
        assert done.counts.rejected == 0, "a test wrote a record that nobody would store"
        self.lines.clear()
        seen = await self.book.names(
            addresses, device=device, since=T0 - 24 * 60 * MINUTE, until=T0 + 60 * MINUTE
        )
        return set(seen)


@pytest.fixture
def records(app_engine: AsyncEngine, db_settings: Settings) -> Records:
    return Records(app_engine, db_settings)


async def test_the_names_that_a_device_asked_for_are_counted_by_kind(records: Records) -> None:
    records.record("tls", PLUG, CLOUD, tls={"sni": "cloud.example", "version": "TLS 1.3"})
    records.record("tls", PLUG, CLOUD, at=T0 + MINUTE, tls={"sni": "cloud.example"})
    records.record("tls", PLUG, CLOUD, at=T0 + MINUTE, tls={"version": "TLS 1.3"})
    records.record("http", PLUG, CLOUD, port=80, http={"hostname": "", "url": "/"})
    records.record("http", PLUG, CLOUD, port=80, http={"hostname": "api.example", "url": "/"})
    # Suricata 8 writes an answer from the resolver to the device, 7.0.3 the other way round.
    records.answer("eight.example", CLOUD, "198.51.100.9", src=ROUTER, dest=PLUG)
    records.answer("seven.example", CLOUD, src=PLUG, dest=ROUTER)

    assert await records.names(CLOUD) == {
        NameSeen(CLOUD, "cloud.example", NameSource.tls, 2),
        NameSeen(CLOUD, "api.example", NameSource.http, 1),
        NameSeen(CLOUD, "eight.example", NameSource.dns, 1),
        NameSeen(CLOUD, "seven.example", NameSource.dns, 1),
    }


async def test_what_another_machine_asked_for_or_long_ago_names_nothing(records: Records) -> None:
    records.record("tls", PHONE, CLOUD, tls={"sni": "phone.example"})
    records.answer("phone.example", CLOUD, src=ROUTER, dest=PHONE)
    records.record("tls", PLUG, CLOUD, at=T0 - 25 * 60 * MINUTE, tls={"sni": "old.example"})
    records.record("tls", PLUG, CLOUD, at=T0 + 61 * MINUTE, tls={"sni": "later.example"})
    records.record("tls", PLUG, "203.0.113.56", tls={"sni": "neighbour.example"})
    assert await records.names(CLOUD) == set()
    assert await records.names(CLOUD, device=None) == set()


async def test_an_address_of_the_longer_kind_is_found_as_the_sensor_writes_it(
    records: Records,
) -> None:
    full = "2001:0db8:0000:0000:0000:0000:0000:0007"
    records.answer("full.example", full, src=ROUTER, dest=PLUG)
    records.answer("short.example", CLOUD6, src=ROUTER, dest=PLUG)
    names = await records.names(CLOUD6)
    assert {(n.address, n.name) for n in names} == {
        (CLOUD6, "full.example"),
        (CLOUD6, "short.example"),
    }


async def test_the_inventory_names_a_machine_by_its_narrowest_network(records: Records) -> None:
    # The service refuses networks that overlap. Two people who save at once can still make them.
    house, plug = [
        await records.assets.create(
            AssetSpec.model_validate(
                {"hostname": hostname, "environment": "lab", "networks": [{"cidr": cidr}]}
            ),
            T0,
        )
        for hostname, cidr in (("house", "10.10.0.0/24"), ("kitchen-plug", f"{PLUG}/32"))
    ]
    inventory = NameSource.inventory
    assert await records.names(PLUG, PHONE, CLOUD) == {
        NameSeen(PLUG, "kitchen-plug", inventory),
        NameSeen(PHONE, "house", inventory),
    }
    await AssetService(records.assets).deactivate(plug.id)
    assert await records.names(PLUG) == {NameSeen(PLUG, house.hostname or "", inventory)}


async def test_the_first_contact_is_the_oldest_record_of_that_service(records: Records) -> None:
    day = 24 * 60 * MINUTE
    records.flow(PLUG, "198.51.100.7", at=T0 - 9 * day)
    records.flow(PLUG, "203.0.113.4", at=T0 - 3 * day)
    records.flow(PLUG, CLOUD, at=T0)
    # Another port, another machine and another network are no contact with this service.
    records.flow(PLUG, CLOUD, at=T0 - 5 * day, port=80)
    records.flow(PHONE, CLOUD, at=T0 - 6 * day)
    records.flow(PLUG, "203.0.114.1", at=T0 - 7 * day)
    await records.names()
    never = Service(PLUG, "192.0.2.0/24", 443)

    found = await records.book.first_contacts([SERVICE, never])

    assert found == {SERVICE: FirstContact(at=T0 - 3 * day, device_since=T0 - 9 * day)}
    assert await records.book.first_contacts([]) == {}


async def test_an_old_service_does_not_look_new_once_its_old_calls_are_deleted(
    records: Records, retention_engine: AsyncEngine
) -> None:
    """The nightly deletion keeps an old event only if an alert points at it. A television with
    such an alert from January was on record since then, and the service of its maker since the day
    up to which everything had been deleted. That is what a program that calls home looks like."""
    day = 24 * 60 * MINUTE
    scanned, flagged, new = "198.51.100.7", "192.0.2.9", "198.51.100.80"
    for ago in range(200, -1, -10):
        records.flow(PLUG, CLOUD, at=T0 - ago * day)
        records.flow(PLUG, flagged, at=T0 - ago * day + MINUTE)
    records.flow(PLUG, scanned, at=T0 - 195 * day)
    records.flow(PLUG, new, at=T0 - 3 * day)
    await records.names()
    await records.alert(T0 - 195 * day, scanned)
    await records.alert(T0 - 150 * day + MINUTE, flagged)
    known, recent = Service(PLUG, "192.0.2.0/24", 443), Service(PLUG, f"{new}/32", 443)

    before = await records.book.first_contacts([SERVICE, known, recent])
    store = SqlRetentionStore(retention_engine)
    await store.prune(EVENTS, T0 - 95 * day, batch=1_000, max_batches=1)
    after = await records.book.first_contacts([SERVICE, known, recent])

    since = T0 - 200 * day
    assert before == {
        SERVICE: FirstContact(at=since, device_since=since),
        known: FirstContact(at=since + MINUTE, device_since=since),
        recent: FirstContact(at=T0 - 3 * day, device_since=since),
    }
    whole = T0 - 90 * day
    assert after == {
        SERVICE: FirstContact(at=whole, device_since=whole),
        # Its own alert says that it has been there for longer than that.
        known: FirstContact(at=T0 - 150 * day + MINUTE, device_since=T0 - 150 * day + MINUTE),
        recent: FirstContact(at=T0 - 3 * day, device_since=whole),
    }


async def test_a_device_that_joined_lately_is_looked_up_as_quickly(
    records: Records, app_engine: AsyncEngine, migrator_engine: AsyncEngine
) -> None:
    """Its first record was looked for among everybody's, from the oldest one on. After some months
    of a house with ten devices that took longer than a lookup may, and the page of the alert did
    not say when the device had called for the first time."""
    records.flow(PLUG, CLOUD, at=T0)
    await records.names()
    async with migrator_engine.begin() as connection:
        await connection.execute(
            text("""
                INSERT INTO events (batch_id, event_hash, event_time, event_type,
                                    src_ip, dest_ip, src_port, dest_port, proto, payload)
                SELECT batch_id, sha256(CAST(CAST(n AS text) AS bytea)),
                       event_time - n * interval '1 minute', event_type,
                       CAST('10.10.0.' || 100 + n % 10 AS inet), dest_ip, src_port, dest_port,
                       proto, payload
                FROM events, generate_series(9999, 1, -1) AS n
            """)
        )
        await connection.execute(text("ANALYZE events"))

    asked: list[tuple[str, Any]] = []

    def note(*call: Any) -> None:
        asked.append((call[2], call[3]))

    event.listen(app_engine.sync_engine, "before_cursor_execute", note)
    try:
        found = await records.book.first_contacts([SERVICE])
    finally:
        event.remove(app_engine.sync_engine, "before_cursor_execute", note)
    assert found == {SERVICE: FirstContact(at=T0, device_since=T0)}

    question, about = asked[-1]
    async with app_engine.connect() as connection:
        plan = await connection.exec_driver_sql(
            f"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {question}", about
        )
        read = plan.scalar_one()[0]["Plan"]
    assert read["Shared Hit Blocks"] + read["Shared Read Blocks"] < 100


async def test_a_lookup_that_takes_too_long_leaves_the_names_out(
    records: Records, app_engine: AsyncEngine, migrator_engine: AsyncEngine
) -> None:
    """A device that floods its network fills the very tables that are read here, and the alert
    about it has to open all the same."""
    records.record("tls", PLUG, CLOUD, tls={"sni": "cloud.example"})
    assert await records.names(CLOUD)
    book = SqlAddressBook(make_session_factory(app_engine), patience_ms=50)
    async with migrator_engine.begin() as connection:
        await connection.execute(text("LOCK TABLE events IN ACCESS EXCLUSIVE MODE"))
        assert await book.names([CLOUD], device=PLUG, since=T0, until=T0) == ()
        assert await book.first_contacts([SERVICE]) == {}
    assert await book.first_contacts([SERVICE]), "and only that one lookup was given up"


async def test_no_address_costs_no_question(records: Records) -> None:
    assert await records.names() == set()
