"""Which addresses an alert speaks of, and which few names are shown for them (ADR-049)."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from aegisnet.domain.enums import AlertStatus, EntityType, NameSource
from aegisnet.domain.names import MAX_ADDRESSES, NAMES_EACH, addresses_in, best
from aegisnet.domain.ports import (
    AddressName,
    AlertRecord,
    FirstContact,
    NameSeen,
    Service,
    SignatureName,
)
from aegisnet.services.address_service import NAMES_FROM, AddressService
from tests.fakes import FakeAddressBook

pytestmark = pytest.mark.unit

T0 = datetime(2026, 9, 5, 9, 0, tzinfo=UTC)
PLUG = "10.10.0.42"
CLOUD = "203.0.113.55"


def seen(name: str, source: str = "dns", *, address: str = CLOUD, times: int = 1) -> NameSeen:
    return NameSeen(address, name, NameSource(source), times)


def alert(**changes: object) -> AlertRecord:
    record = AlertRecord(
        id=uuid4(),
        rule_id="D-004",
        rule_version=2,
        dedup_key=f"D-004:{uuid4()}",
        severity=4,
        confidence=0.9,
        severity_rationale={},
        entity_type=EntityType.src_ip,
        entity_value=PLUG,
        first_seen=T0,
        last_seen=T0 + timedelta(minutes=50),
        evidence={"destination": f"{CLOUD}:443"},
        event_count=50,
        status=AlertStatus.open,
        created_at=T0,
    )
    return replace(record, **changes)  # type: ignore[arg-type]


def test_the_addresses_of_every_rule_are_found_and_the_machine_comes_first() -> None:
    evidence = [
        {"destination": "203.0.113.55:443", "beaconing_destinations": ["198.51.100.7:8443"]},
        {"sample_targets": ["203.0.113.9:22", "203.0.113.55:80"], "connections": 50},
        {"sample_dest_hosts": ["10.10.0.20", "10.10.0.21"], "sample_dest_ports": [22, 80]},
        {"sample_destinations": ["198.51.100.8"], "top_domain": "example.test"},
        {"destination": "2001:db8::7:443", "window_start": "2026-09-05T09:00:00+00:00"},
    ]
    assert addresses_in(PLUG, evidence) == (
        PLUG,
        "203.0.113.55",
        "198.51.100.7",
        "203.0.113.9",
        "10.10.0.20",
        "10.10.0.21",
        "198.51.100.8",
        "2001:db8::7",
    )


def test_what_is_no_address_is_left_out_and_the_list_is_bounded() -> None:
    assert addresses_in("example.test", [{"destination": "nonsense"}, {"destination": 5}]) == ()
    many = {"sample_dest_hosts": [f"10.0.{n // 250}.{n % 250 + 1}" for n in range(500)]}
    assert len(addresses_in(PLUG, [many])) == MAX_ADDRESSES


def test_the_most_telling_name_comes_first_and_each_name_once() -> None:
    names = best(
        [
            seen("cloud.example", times=400),
            seen("rare.example"),
            seen("api.example", "http", times=3),
            seen("Cloud.example.", "tls", times=2),
        ]
    )
    # What was given while connecting is worth more than what was only looked up.
    assert [(n.name, n.source.value) for n in names] == [
        ("Cloud.example", "tls"),
        ("api.example", "http"),
        ("rare.example", "dns"),
    ]


def test_a_machine_of_the_inventory_is_called_what_its_owner_calls_it() -> None:
    names = best(
        [seen("plug.local", address=PLUG), seen("kitchen-plug", "inventory", address=PLUG)]
    )
    assert [n.name for n in names] == ["kitchen-plug", "plug.local"]


def test_a_name_that_is_an_address_is_no_name_and_nobody_can_fill_the_page() -> None:
    assert best([seen(CLOUD, "http"), seen("2001:db8::1", "tls"), seen(".")]) == ()
    hostile = [seen(f"{n}.{'x' * 400}", times=n) for n in range(1, 50)]
    names = best(hostile)
    assert len(names) == NAMES_EACH and all(len(n.name) <= 253 for n in names)


async def test_the_service_asks_about_the_alerts_and_the_day_before_them() -> None:
    book = FakeAddressBook()
    book.seen = [seen("cloud.example", "tls"), seen("elsewhere.example", address="192.0.2.1")]
    service = Service(PLUG, "203.0.113.0/24", 443)
    book.contacts = {service: FirstContact(T0 - timedelta(days=9), T0 - timedelta(days=30))}
    later = alert(
        first_seen=T0 + timedelta(hours=3),
        last_seen=T0 + timedelta(hours=4),
        evidence={"sample_dest_hosts": ["198.51.100.7"]},
        rule_id="D-001",
    )

    facts = await AddressService(book).about([alert(), later])

    assert facts.names == (AddressName(CLOUD, "cloud.example", NameSource.tls),)
    assert facts.first_contacts == book.contacts
    assert facts.signatures == ()
    [asked] = book.asked
    assert asked == {
        "addresses": (PLUG, CLOUD, "198.51.100.7"),
        "device": PLUG,
        "since": T0 - NAMES_FROM,
        "until": T0 + timedelta(hours=4),
    }


async def test_only_an_alert_that_names_signatures_is_asked_what_they_are_called() -> None:
    book = FakeAddressBook()
    known = alert(rule_id="D-006", evidence={"signature_ids": [2022952]})
    scan = alert(rule_id="D-001", evidence={"sample_dest_hosts": []})
    locky = SignatureName(2022952, "ET MALWARE Ransomware Locky CnC Beacon")
    book.matched = {known.id: [locky], scan.id: [SignatureName(1, "beside the point")]}
    assert (await AddressService(book).about([scan, known])).signatures == (locky,)


async def test_a_case_without_alerts_asks_nothing() -> None:
    book = FakeAddressBook()
    facts = await AddressService(book).about([])
    assert facts.names == () and facts.first_contacts == {} and book.asked == []


async def test_an_alert_about_a_domain_has_no_device_to_ask_about() -> None:
    book = FakeAddressBook()
    await AddressService(book).about([alert(entity_value="example.test", evidence={})])
    [asked] = book.asked
    assert asked["device"] is None and asked["addresses"] == ()
