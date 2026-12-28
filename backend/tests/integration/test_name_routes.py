"""What the addresses of a case are called, over HTTP: on the alert, on the case, in the exported
report, and never in what a brief is written from (ADR-049)."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from aegisnet.domain.assets import AssetSpec
from aegisnet.domain.enums import AlertAssetRole, EntityType, NameSource
from aegisnet.domain.ports import FirstContact, NameSeen, NewAlert, Service, SignatureName
from aegisnet.domain.reports import escape
from aegisnet.services.brief_service import BriefService
from aegisnet.services.correlation_service import CorrelationService
from tests.fakes import FakeWiring

pytestmark = pytest.mark.integration

ALERTS = "/api/v1/alerts"
INCIDENTS = "/api/v1/incidents"
T0 = datetime(2026, 9, 5, 9, 0, tzinfo=UTC)
PLUG, CLOUD, STRANGER = "10.10.0.42", "203.0.113.55", "198.51.100.7"
SERVICE = Service(PLUG, "203.0.113.0/24", 443)
MET = FirstContact(at=T0 - timedelta(days=9), device_since=T0 - timedelta(days=30))


@pytest.fixture
async def case(wiring: FakeWiring) -> UUID:
    """A plug of the inventory calls its cloud, and scans a machine that has no name."""
    plug = await wiring.assets.create(
        AssetSpec.model_validate(
            {"hostname": "kitchen-plug", "environment": "lab", "networks": [{"cidr": f"{PLUG}/32"}]}
        )
    )
    common = {
        "severity_rationale": {"result": 3},
        "entity_type": EntityType.src_ip,
        "entity_value": PLUG,
        "first_seen": T0,
        "last_seen": T0 + timedelta(minutes=50),
        "event_count": 50,
        "samples": (),
        "assets": ((plug.id, AlertAssetRole.source),),
    }
    beacon = NewAlert(
        rule_id="D-004",
        rule_version=2,
        dedup_key="D-004:beacon",
        severity=4,
        confidence=0.9,
        evidence={"destination": f"{CLOUD}:443", "connections": 50},
        **common,  # type: ignore[arg-type]
    )
    scan = NewAlert(
        rule_id="D-001",
        rule_version=2,
        dedup_key="D-001:scan",
        severity=3,
        confidence=0.7,
        evidence={"sample_dest_hosts": [STRANGER], "distinct_dest_ports": 60},
        **common,  # type: ignore[arg-type]
    )
    wiring.address_book.seen = [
        NameSeen(PLUG, "kitchen-plug", NameSource.inventory),
        NameSeen(CLOUD, "cloud.example", NameSource.dns, 3),
        NameSeen(CLOUD, "[api](http://evil.test)", NameSource.http, 1),
    ]
    wiring.address_book.contacts = {SERVICE: MET}
    await wiring.alert_store.create_many([beacon, scan], wiring.clock())
    correlation = CorrelationService(wiring.incident_store, wiring.alert_store, clock=wiring.clock)
    await correlation.correlate(T0, T0 + timedelta(hours=1))
    [case_id] = wiring.incident_store.rows
    return case_id


def test_an_alert_says_what_its_addresses_are_called_and_since_when_the_service_is_used(
    client: TestClient, viewer_headers: dict[str, str], case: UUID
) -> None:
    listed = client.get(ALERTS, headers=viewer_headers).json()["items"]
    detail = {
        alert["rule_id"]: client.get(f"{ALERTS}/{alert['id']}", headers=viewer_headers).json()
        for alert in listed
    }
    assert detail["D-004"]["incident_id"] == str(case)
    assert detail["D-004"]["case_number"] == "AEG-2026-0001"
    plug = {"address": PLUG, "name": "kitchen-plug", "source": "inventory"}
    assert detail["D-004"]["names"] == [
        plug,
        {"address": CLOUD, "name": "[api](http://evil.test)", "source": "http"},
        {"address": CLOUD, "name": "cloud.example", "source": "dns"},
    ]
    contact = detail["D-004"]["first_contact"]
    assert datetime.fromisoformat(contact["at"]) == MET.at
    assert datetime.fromisoformat(contact["device_since"]) == MET.device_since
    # Only the rule about a rhythm is about one service.
    assert detail["D-001"]["names"] == [plug] and detail["D-001"]["first_contact"] is None


def test_a_case_is_named_after_the_machine_and_says_what_each_service_is_called(
    client: TestClient, wiring: FakeWiring, viewer_headers: dict[str, str], case: UUID
) -> None:
    [plug] = wiring.asset_store.rows
    body = client.get(f"{INCIDENTS}/{case}", headers=viewer_headers).json()
    assert body["title"] == f"Port scan and beaconing from kitchen-plug ({PLUG})"
    assert body["primary_asset_id"] == str(plug)
    assert body["correlation_key"] == f"src_ip={PLUG}", "a new name does not split a case"
    assert {n["name"] for n in body["names"]} >= {"kitchen-plug", "cloud.example"}
    [service] = body["services"]
    assert service["network"] == SERVICE.network
    assert service["names"] == ["[api](http://evil.test)", "cloud.example"]
    assert datetime.fromisoformat(service["first_contact"]["at"]) == MET.at


def test_a_report_lists_the_names_as_text_and_says_what_they_are_worth(
    client: TestClient, analyst_headers: dict[str, str], case: UUID
) -> None:
    report = client.get(f"{INCIDENTS}/{case}/report.md", headers=analyst_headers).text
    section = report.split("## What the addresses are called")[1].split("## Timeline")[0]
    assert escape("cloud.example") in section and "proves nothing about who answers" in section
    assert escape("[api](http://evil.test)") in section
    assert "](http" not in report, "a name cannot become a link"


async def test_no_name_is_in_what_a_brief_is_written_from(wiring: FakeWiring, case: UUID) -> None:
    detail = await wiring.incident_store.get(case)
    assert detail is not None and "kitchen-plug" in detail.incident.title
    packet, _ = wiring.briefs._packet(detail)
    sent = packet.serialise()
    assert "D-004" in sent
    for private in ("kitchen", "plug", "cloud.example", "evil.test", PLUG, CLOUD):
        assert private not in sent


async def test_a_brief_is_told_which_public_addresses_are_the_operators_own(
    wiring: FakeWiring, case: UUID
) -> None:
    detail = await wiring.incident_store.get(case)
    assert detail is not None
    briefs = wiring.briefs
    assert re.search(r'"destination":"ext-\d:443"', briefs._packet(detail)[0].serialise())
    ours = BriefService(
        briefs._incidents,
        briefs._briefs,
        briefs._client,
        samples_dir=briefs._samples,
        home_networks=(ip_network(f"{CLOUD}/32"),),
    )
    sent = ours._packet(detail)[0].serialise()
    assert re.search(r'"destination":"int-\d:443"', sent) and CLOUD not in sent


async def test_known_malware_is_called_by_its_name(
    client: TestClient, wiring: FakeWiring, analyst_headers: dict[str, str]
) -> None:
    """On the alert, on the case and in the report, and never in what a brief is written from."""
    trojan = NewAlert(
        rule_id="D-006",
        rule_version=1,
        dedup_key="D-006:known",
        severity=5,
        confidence=0.8,
        severity_rationale={"result": 5},
        entity_type=EntityType.src_ip,
        entity_value=STRANGER,
        first_seen=T0,
        last_seen=T0 + timedelta(minutes=1),
        evidence={"signature_ids": [2022952, 2024218], "matches": 9, "distinct_signatures": 2},
        event_count=9,
        samples=(),
        assets=(),
    )
    await wiring.alert_store.create_many([trojan], wiring.clock())
    [alert_id] = wiring.alert_store.rows
    wiring.address_book.matched = {
        alert_id: [
            SignatureName(2022952, "ET MALWARE Ransomware Locky CnC Beacon"),
            SignatureName(2024218, "anybody | may [write](http://evil.test) a signature"),
        ]
    }
    correlation = CorrelationService(wiring.incident_store, wiring.alert_store, clock=wiring.clock)
    await correlation.correlate(T0, T0 + timedelta(hours=1))
    [case] = wiring.incident_store.rows

    named = [
        {"id": 2022952, "text": "ET MALWARE Ransomware Locky CnC Beacon"},
        {"id": 2024218, "text": "anybody | may [write](http://evil.test) a signature"},
    ]
    for path in (f"{ALERTS}/{alert_id}", f"{INCIDENTS}/{case}"):
        assert client.get(path, headers=analyst_headers).json()["signatures"] == named
    report = client.get(f"{INCIDENTS}/{case}/report.md", headers=analyst_headers).text
    section = report.split("## What the signatures recognise")[1].split("## ")[0]
    assert "2022952" in section and escape("Ransomware Locky CnC Beacon") in section
    assert "](http" not in report and escape("anybody | may") in section

    detail = await wiring.incident_store.get(case)
    assert detail is not None
    sent = wiring.briefs._packet(detail)[0].serialise()
    assert "D-006" in sent and "Locky" not in sent and "evil.test" not in sent


def test_an_alert_without_names_says_so_and_a_report_has_no_empty_table(
    client: TestClient, wiring: FakeWiring, analyst_headers: dict[str, str], case: UUID
) -> None:
    wiring.address_book.seen, wiring.address_book.contacts = [], {}
    body = client.get(f"{INCIDENTS}/{case}", headers=analyst_headers).json()
    assert body["names"] == [] and body["services"][0]["first_contact"] is None
    report = client.get(f"{INCIDENTS}/{case}/report.md", headers=analyst_headers).text
    assert "What the addresses are called" not in report
    assert body["signatures"] == [] and "What the signatures" not in report
