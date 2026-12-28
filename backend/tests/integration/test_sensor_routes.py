"""How the sensors are doing, over HTTP: a sensor speaks for itself and for nobody else, and
everybody who reads the queue hears when one has gone quiet (ADR-050)."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient

from aegisnet.domain.enums import Unfinished
from aegisnet.domain.ports import RulesRecord, UnfinishedRun
from tests.fakes import FakeWiring

pytestmark = pytest.mark.integration

SENSORS = "/api/v1/sensors"
REPORT = "/api/v1/sensors/report"
SAID = {
    "seconds": 600,
    "packets": 182_334,
    "lost": 12,
    "signatures": 53_754,
    "signatures_failed": 1,
}
MINUTE = timedelta(minutes=1)
DAY = timedelta(days=1)


@pytest.fixture
async def sensor(wiring: FakeWiring) -> dict[str, str]:
    token, _ = await wiring.auth.create_service_token("sensor-1", created_by=None, ttl=90 * DAY)
    return {"X-Ingest-Token": token}


def ask(client: TestClient, headers: dict[str, str]) -> Any:
    answer = client.get(SENSORS, headers=headers)
    assert answer.status_code == 200, answer.text
    return answer.json()


async def test_nobody_hears_of_sensors_where_there_are_none(
    client: TestClient, viewer_headers: dict[str, str], sensor: dict[str, str]
) -> None:
    """A token that only ever uploaded a file by hand is no sensor, and is not missed."""
    sent = client.post(
        "/api/v1/ingest/eve", params={"source_label": "by-hand"}, content=b"{}", headers=sensor
    )
    assert sent.status_code == 202
    nothing = {"ran_at": None, "stopped": False, "unfinished": None, "without_case": 0}
    assert ask(client, viewer_headers) == {"sensors": [], "rules": nothing}


async def test_a_sensor_says_how_it_is_doing(
    client: TestClient, wiring: FakeWiring, viewer_headers: dict[str, str], sensor: dict[str, str]
) -> None:
    assert client.post(REPORT, json=SAID, headers=sensor).status_code == 204
    wiring.sensor_store.state = RulesRecord(wiring.clock.now, None)
    now = wiring.clock.now.isoformat().replace("+00:00", "Z")
    [token] = wiring.service_tokens.rows.values()

    body = ask(client, viewer_headers)

    assert body["sensors"] == [
        {
            "id": str(token.id),
            "name": "sensor-1",
            "heard_at": now,
            "token_expires_at": token.expires_at.isoformat().replace("+00:00", "Z"),
            "report": SAID | {"received_at": now},
            "problems": [],
        }
    ]
    fine = {"ran_at": now, "stopped": False, "unfinished": None, "without_case": 0}
    assert body["rules"] == fine


async def test_a_sensor_that_goes_quiet_is_missed(
    client: TestClient, wiring: FakeWiring, sensor: dict[str, str]
) -> None:
    client.post(REPORT, json=SAID, headers=sensor)
    wiring.clock.advance(61 * MINUTE)
    wiring.sensor_store.state = RulesRecord(wiring.clock.now, None)
    [(record, problems)] = (await wiring.sensors.health()).sensors
    assert record.name == "sensor-1" and problems == ("silent",)

    # Records count as well as a report does, and so does a token that ended.
    client.post(
        "/api/v1/ingest/eve", params={"source_label": "sensor-1"}, content=b"{}", headers=sensor
    )
    [(_, problems)] = (await wiring.sensors.health()).sensors
    assert problems == ()
    wiring.clock.advance(90 * DAY)
    health = await wiring.sensors.health()
    assert [problems for _, problems in health.sensors] == [("access_ended",)]
    assert health.rules_stopped, "and nobody has looked at anything for ninety days"


async def test_hours_that_the_rules_did_not_finish_are_named(
    client: TestClient, wiring: FakeWiring, viewer_headers: dict[str, str]
) -> None:
    now = wiring.clock.now
    run = UnfinishedRun("D-004", now - DAY, now, Unfinished.too_many_records)
    wiring.sensor_store.state = RulesRecord(now, run, without_case=3)
    rules = ask(client, viewer_headers)["rules"]
    assert rules["unfinished"]["rule_id"] == "D-004"
    assert rules["unfinished"]["why"] == "too_many_records"
    assert rules["without_case"] == 3


async def test_only_a_sensor_can_report_and_only_about_itself(
    client: TestClient, wiring: FakeWiring, admin_headers: dict[str, str], sensor: dict[str, str]
) -> None:
    assert client.post(REPORT, json=SAID, headers=admin_headers).status_code == 403
    assert client.post(REPORT, json=SAID).status_code == 401
    other, _ = await wiring.auth.create_service_token("sensor-2", created_by=None, ttl=DAY)
    client.post(REPORT, json=SAID, headers=sensor)
    client.post(REPORT, json=SAID | {"packets": 0}, headers={"X-Ingest-Token": other})
    found = (await wiring.sensors.health()).sensors
    assert [(record.name, record.report.packets) for record, _ in found] == [
        ("sensor-1", 182_334),
        ("sensor-2", 0),
    ]


@pytest.mark.parametrize(
    "wrong",
    [
        {"packets": -1},
        {"packets": 2**63},
        {"signatures": 2**31},
        {"seconds": 0},
        {"lost": None},
        {"name": "sensor-9"},
    ],
)
async def test_a_report_with_anything_else_in_it_is_refused(
    client: TestClient, wiring: FakeWiring, sensor: dict[str, str], wrong: dict[str, Any]
) -> None:
    assert client.post(REPORT, json={**SAID, **wrong}, headers=sensor).status_code == 422
    assert wiring.sensor_store.reports == {}


async def test_a_new_secret_for_the_same_sensor(
    client: TestClient, wiring: FakeWiring, sensor: dict[str, str]
) -> None:
    """What the guide says when a token runs out: the sensor keeps its name and its place, and
    the old secret opens nothing any more."""
    client.post(REPORT, json=SAID, headers=sensor)
    renewed = await wiring.auth.renew_service_token(" sensor-1 ", ttl=30 * DAY)
    assert renewed is not None
    fresh = {"X-Ingest-Token": renewed[0]}
    assert client.post(REPORT, json=SAID, headers=sensor).status_code == 401
    assert client.post(REPORT, json=SAID, headers=fresh).status_code == 204
    [(record, _)] = (await wiring.sensors.health()).sensors
    assert record.expires_at == wiring.clock.now + 30 * DAY

    assert await wiring.auth.renew_service_token("sensor-2", ttl=DAY) is None
    with pytest.raises(ValueError, match="between 1 second and 365 days"):
        await wiring.auth.renew_service_token("sensor-1", ttl=366 * DAY)
    await wiring.auth.revoke_service_token(record.id)
    assert await wiring.auth.renew_service_token("sensor-1", ttl=DAY) is None, "it was revoked"
    assert (await wiring.sensors.health()).sensors == ()
