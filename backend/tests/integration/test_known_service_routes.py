"""Knowing a regular connection over HTTP: whoever closes a case says it, everybody can read it,
and what is hidden from then on is on record (ADR-048)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

from aegisnet.domain.enums import AuditResult, EntityType
from aegisnet.domain.ports import NewAlert
from aegisnet.services.correlation_service import CorrelationService
from tests.fakes import FakeWiring

pytestmark = pytest.mark.integration

INCIDENTS = "/api/v1/incidents"
KNOWN = "/api/v1/known-services"
T0 = datetime(2026, 9, 5, 9, 0, tzinfo=UTC)
PLUG = "10.10.0.42"
SERVICE = {"device": PLUG, "network": "203.0.113.0/24", "port": 443}
REPORTED = SERVICE | {"known_since": None, "first_contact": None, "names": []}
BENIGN = {"status": "closed_benign", "remember_services": True, "closure_reason": "the plug"}


def beacon(day: int = 0, *, to: str = "203.0.113.55:443", rule: str = "D-004") -> NewAlert:
    at = T0 + timedelta(days=day)
    return NewAlert(
        rule_id=rule,
        rule_version=2,
        dedup_key=f"{rule}:{PLUG}:{to}:{day}",
        severity=4,
        confidence=0.9,
        severity_rationale={"result": 4},
        entity_type=EntityType.src_ip,
        entity_value=PLUG,
        first_seen=at,
        last_seen=at + timedelta(minutes=50),
        evidence={"destination": to, "connections": 50},
        event_count=50,
        samples=(),
        assets=(),
    )


async def sweep(wiring: FakeWiring, *alerts: NewAlert) -> None:
    await wiring.alert_store.create_many(alerts, wiring.clock())
    correlation = CorrelationService(wiring.incident_store, wiring.alert_store, clock=wiring.clock)
    await correlation.correlate(T0, T0 + timedelta(days=6))


@pytest.fixture
async def case(wiring: FakeWiring) -> UUID:
    await sweep(wiring, beacon())
    [case_id] = wiring.incident_store.rows
    return case_id


def move(client: TestClient, case: UUID, headers: dict[str, str], body: dict[str, Any]) -> Any:
    """Read the case, and then move it, as the page does."""
    seen = client.get(f"{INCIDENTS}/{case}", headers=headers).json()["revision"]
    return client.post(
        f"{INCIDENTS}/{case}/status", json={"revision": seen, **body}, headers=headers
    )


async def test_a_case_closed_as_known_does_not_come_back_the_next_day(
    client: TestClient, wiring: FakeWiring, analyst_headers: dict[str, str], case: UUID
) -> None:
    before = client.get(f"{INCIDENTS}/{case}", headers=analyst_headers).json()
    assert before["services"] == [
        {**SERVICE, "known_since": None, "first_contact": None, "names": []}
    ]

    closed = move(client, case, analyst_headers, BENIGN)

    assert closed.status_code == 200, closed.text
    [service] = closed.json()["services"]
    assert service["known_since"] is not None
    last = closed.json()["timeline"][-1]
    assert last["entry_type"] == "observation" and "is known now" in last["summary"]
    # Whoever may read a case reads this sentence, and a brief may be written from it.
    assert PLUG not in last["summary"] and "203.0.113" not in last["summary"]

    # The next day the plug calls another machine of the same service, and also a stranger.
    await sweep(wiring, beacon(1, to="203.0.113.90:443"), beacon(1, to="198.51.100.7:443"))

    cases = client.get(INCIDENTS, params={"open": True}, headers=analyst_headers).json()["items"]
    [opened] = cases
    detail = client.get(f"{INCIDENTS}/{opened['id']}", headers=analyst_headers).json()
    assert [a["evidence"]["destination"] for a in detail["alerts"]] == ["198.51.100.7:443"]
    [quiet] = client.get(
        "/api/v1/alerts", params={"status": "suppressed"}, headers=analyst_headers
    ).json()["items"]
    assert quiet["evidence"]["destination"] == "203.0.113.90:443"
    why = client.get(f"/api/v1/alerts/{quiet['id']}", headers=analyst_headers).json()
    assert why["known_service"]["incident_id"] == str(case)
    assert why["known_service"]["closure_reason"] == "the plug"


async def test_a_known_service_is_judged_by_every_other_rule(
    client: TestClient, wiring: FakeWiring, analyst_headers: dict[str, str], case: UUID
) -> None:
    move(client, case, analyst_headers, BENIGN)
    await sweep(wiring, beacon(1), beacon(1, rule="D-006"))
    [opened] = client.get(INCIDENTS, params={"open": True}, headers=analyst_headers).json()["items"]
    assert opened["title"] == f"Malware traffic from {PLUG}"


async def test_a_viewer_reads_the_list_and_an_analyst_takes_a_service_off_it(
    client: TestClient,
    wiring: FakeWiring,
    analyst_headers: dict[str, str],
    viewer_headers: dict[str, str],
    case: UUID,
) -> None:
    move(client, case, analyst_headers, BENIGN)
    page = client.get(KNOWN, headers=viewer_headers)
    assert page.status_code == 200, page.text
    [known] = page.json()["items"]
    assert known | SERVICE == known
    assert (known["case_number"], known["closure_reason"]) == ("AEG-2026-0001", "the plug")
    assert client.delete(f"{KNOWN}/{known['id']}", headers=viewer_headers).status_code == 403

    removed = client.delete(f"{KNOWN}/{known['id']}", headers=analyst_headers)

    assert removed.status_code == 200, removed.text
    assert removed.json()["removed_at"] is not None
    assert client.get(KNOWN, headers=viewer_headers).json()["items"] == []
    for gone in (known["id"], uuid4()):
        answer = client.delete(f"{KNOWN}/{gone}", headers=analyst_headers)
        assert answer.status_code == 404 and answer.json()["error"]["code"] == "not_found"
    await sweep(wiring, beacon(2))
    assert client.get(INCIDENTS, params={"open": True}, headers=viewer_headers).json()["items"]


async def test_what_is_hidden_and_what_is_shown_again_is_audited_in_full(
    client: TestClient, wiring: FakeWiring, analyst_headers: dict[str, str], case: UUID
) -> None:
    said = f"{PLUG} -> 203.0.113.0/24 port 443"
    move(client, case, analyst_headers, BENIGN)
    [known] = client.get(KNOWN, headers=analyst_headers).json()["items"]
    client.delete(f"{KNOWN}/{known['id']}", headers=analyst_headers)
    wiring.clock.advance(timedelta(minutes=1))
    move(client, case, analyst_headers, {"status": "investigating"})
    move(client, case, analyst_headers, BENIGN)
    wiring.clock.advance(timedelta(minutes=1))
    move(client, case, analyst_headers, {"status": "investigating"})

    entries = [e for e in wiring.audit_store.entries if e.action.startswith(("inc", "known"))]
    assert [
        (e.action, e.detail.get("remembered"), e.detail.get("taken_back")) for e in entries
    ] == [
        ("incident.status_changed", [said], None),
        ("known_service.removed", None, None),
        ("incident.status_changed", None, None),
        ("incident.status_changed", [said], None),
        ("incident.status_changed", None, [said]),
    ]
    assert entries[1].detail == {"service": said, "case_number": "AEG-2026-0001"}
    assert all(entry.actor_user_id is not None for entry in entries)


async def test_a_case_that_is_opened_again_takes_back_what_it_made_known(
    client: TestClient, wiring: FakeWiring, analyst_headers: dict[str, str], case: UUID
) -> None:
    move(client, case, analyst_headers, BENIGN)
    wiring.clock.advance(timedelta(minutes=5))
    reopened = move(client, case, analyst_headers, {"status": "investigating"})
    assert reopened.json()["services"] == [
        {**SERVICE, "known_since": None, "first_contact": None, "names": []}
    ]
    assert "reported again" in reopened.json()["timeline"][-1]["summary"]
    assert client.get(KNOWN, headers=analyst_headers).json()["items"] == []


@pytest.mark.parametrize("status", ["closed_true_positive", "closed_false_positive", "triaging"])
def test_only_what_is_benign_can_be_known(
    client: TestClient, analyst_headers: dict[str, str], case: UUID, status: str
) -> None:
    body = {"status": status, "remember_services": True}
    refused = move(client, case, analyst_headers, body)
    assert refused.status_code == 422, refused.text
    assert client.get(KNOWN, headers=analyst_headers).json()["items"] == []


async def test_a_service_that_joined_after_the_case_was_read_is_not_made_known(
    client: TestClient, wiring: FakeWiring, analyst_headers: dict[str, str], case: UUID
) -> None:
    """The page writes out what will be hidden. A second service that joins the case behind it is
    not on that list, and "expected from now on" would have hidden it all the same (T-2.9)."""
    seen = client.get(f"{INCIDENTS}/{case}", headers=analyst_headers).json()["revision"]
    await sweep(wiring, beacon(to="198.51.100.7:443"))

    refused = move(client, case, analyst_headers, BENIGN | {"revision": seen})

    assert refused.status_code == 409, refused.text
    assert client.get(KNOWN, headers=analyst_headers).json()["items"] == []
    blind = client.post(f"{INCIDENTS}/{case}/status", json=BENIGN, headers=analyst_headers)
    assert blind.status_code == 422, "whoever has not looked cannot say what to expect"
    assert move(client, case, analyst_headers, BENIGN).status_code == 200
    known = client.get(KNOWN, headers=analyst_headers).json()["items"]
    assert sorted(item["network"] for item in known) == ["198.51.100.0/24", "203.0.113.0/24"]


async def test_a_case_about_no_connection_has_none_to_know(
    client: TestClient, wiring: FakeWiring, analyst_headers: dict[str, str]
) -> None:
    await sweep(wiring, beacon(rule="D-001"))
    [case] = wiring.incident_store.rows
    refused = move(client, case, analyst_headers, BENIGN)
    assert refused.status_code == 409, refused.text
    assert client.get(f"{INCIDENTS}/{case}", headers=analyst_headers).json()["status"] == "new"
    [entry] = [e for e in wiring.audit_store.entries if e.action.startswith("incident")]
    assert entry.result is AuditResult.denied
    assert entry.detail["reason"] == "nothing_to_remember"


async def test_the_list_is_read_a_page_at_a_time(
    client: TestClient, wiring: FakeWiring, analyst_headers: dict[str, str]
) -> None:
    await sweep(wiring, *(beacon(to=f"198.51.{net}.7:443") for net in range(5)))
    [case] = wiring.incident_store.rows
    move(client, case, analyst_headers, BENIGN)
    seen: list[str] = []
    cursor = None
    while True:
        params = {"limit": 2, "cursor": cursor} if cursor else {"limit": 2}
        page = client.get(KNOWN, params=params, headers=analyst_headers).json()
        seen += [item["network"] for item in page["items"]]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert sorted(seen) == [f"198.51.{net}.0/24" for net in range(5)]
