"""What counts as one regular connection, for the rule that finds it and for whoever knows it."""

from __future__ import annotations

from datetime import timedelta

import pytest

from aegisnet.domain.detectors import EventWindow
from aegisnet.domain.detectors.beaconing import BeaconingDetector
from aegisnet.domain.known_services import now_known, reported_again, service_of, services_of
from aegisnet.domain.ports import Service
from tests.detectors.conftest import WINDOW_START, flow_row

pytestmark = pytest.mark.unit

PLUG = "10.10.0.42"


@pytest.mark.parametrize(
    ("server", "network"),
    [("203.0.113.55", "203.0.113.0/24"), ("2001:db8:7:9::2004", "2001:db8:7::/48")],
)
def test_a_service_is_what_the_rule_calls_one_relationship(server: str, network: str) -> None:
    """Were the two ever to differ, a service would be known and its alerts would go on."""
    rows = [
        flow_row(WINDOW_START + timedelta(seconds=60 * beat), PLUG, server, 443)
        for beat in range(30)
    ]
    window = EventWindow(WINDOW_START, WINDOW_START + timedelta(hours=1), tuple(rows))
    [found] = BeaconingDetector().run(window)

    service = service_of(found.rule_id, found.entity.value, found.evidence)

    assert service == Service(PLUG, network, 443)
    assert f"{service.network}:{service.port}" == found.dedup_scope


@pytest.mark.parametrize("rule", ["D-001", "D-002", "D-003", "D-005", "D-006"])
def test_no_other_rule_is_about_a_service(rule: str) -> None:
    """A device that is allowed to call its maker is not allowed to scan the network."""
    assert service_of(rule, PLUG, {"destination": "203.0.113.55:443"}) is None


@pytest.mark.parametrize("destination", [None, 7, "", "203.0.113.55", "example.test:443", "::1:x"])
def test_evidence_that_names_no_address_is_no_service(destination: object) -> None:
    assert service_of("D-004", PLUG, {"destination": destination}) is None
    assert service_of("D-004", PLUG, {}) is None


def test_a_case_is_about_each_of_its_services_once() -> None:
    evidence = [{"destination": f"203.0.113.{last}:443"} for last in (55, 90)]
    other = {"destination": "198.51.100.7:8883"}
    alerts = [("D-004", PLUG, e) for e in (*evidence, other)] + [("D-001", PLUG, {})]
    assert services_of(alerts) == (
        Service(PLUG, "198.51.100.0/24", 8883),
        Service(PLUG, "203.0.113.0/24", 443),
    )


def test_the_timeline_counts_in_words_that_fit_the_number() -> None:
    assert "One regular connection" in now_known(1) and "3 regular connections" in now_known(3)
    assert "is reported" in reported_again(1) and "The 2 regular" in reported_again(2)
