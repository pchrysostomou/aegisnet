"""Names and first contacts from the stored events, against PostgreSQL 16 (ADR-049)."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from aegisnet.adapters.db.address_book import SqlAddressBook
from aegisnet.adapters.db.asset_store import SqlAssetStore
from aegisnet.adapters.db.ingest_store import SqlIngestStore
from aegisnet.adapters.db.session import make_session_factory
from aegisnet.config import Settings
from aegisnet.domain.assets import AssetSpec
from aegisnet.domain.enums import IngestMethod, NameSource, SourceType
from aegisnet.domain.ports import BatchProvenance, FirstContact, NameSeen, Service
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
        for table in ("ingest_rejects", "events", "ingest_batches", "asset_networks", "assets"):
            await connection.execute(text(f"DELETE FROM {table}"))  # noqa: S608 - fixed names
    yield


class Records:
    """The records of a sensor, minute by minute, and what the book reads out of them."""

    def __init__(self, engine: AsyncEngine, settings: Settings) -> None:
        sessions = make_session_factory(engine)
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
