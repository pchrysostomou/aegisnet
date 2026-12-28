"""D-002 auth-failure burst: the indicator match, the count, the densest-span guard."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from uuid import uuid4

import pytest

from aegisnet.domain.detectors import (
    AuthBurstDetector,
    AuthBurstParams,
    DetectionError,
    EntityType,
    EventWindow,
)
from aegisnet.domain.detectors.auth_burst import densest_span, is_auth_failure
from aegisnet.domain.enums import EventType
from aegisnet.domain.ports import EventRow
from tests.detectors.conftest import WINDOW_END, WINDOW_START, flow_row

pytestmark = pytest.mark.unit

COMMAND_AND_CONTROL = "Malware Command and Control Activity Detected"
TROJAN = "A Network Trojan was detected"
ATTACKER = "10.10.0.66"


def alert_row(
    when: datetime,
    src: str = ATTACKER,
    dst: str = "10.10.0.20",
    dport: int = 22,
    *,
    signature: str = "ET SCAN Potential SSH Brute Force Attempt",
    category: str = "Attempted Administrator Privilege Gain",
    sid: int = 2001219,
) -> EventRow:
    base = flow_row(when, src, dst, dport, event_type=EventType.alert, event_id=uuid4())
    return EventRow(
        **{
            **{f: getattr(base, f) for f in base.__dataclass_fields__},
            "sig_signature": signature,
            "sig_category": category,
            "sig_signature_id": sid,
            "sig_severity": 2,
        }
    )


def from_the_servers_side(rows: list[EventRow]) -> list[EventRow]:
    """The same failures as a signature that matches the refusal has them written down."""
    return [
        replace(
            row,
            src_ip=row.dest_ip,
            src_port=row.dest_port,
            dest_ip=row.src_ip,
            dest_port=row.src_port,
            direction="to_client",
        )
        for row in rows
    ]


def _window(rows: list[EventRow]) -> EventWindow:
    return EventWindow(WINDOW_START, WINDOW_END, tuple(rows))


def _burst(
    count: int, seconds: float, *, start: datetime = WINDOW_START, **kw: object
) -> list[EventRow]:
    step = seconds / max(count, 1)
    return [alert_row(start + timedelta(seconds=i * step), **kw) for i in range(count)]  # type: ignore[arg-type]


def test_indicator_matching_reads_signature_and_category_case_insensitively() -> None:
    patterns = AuthBurstParams().signature_patterns
    assert is_auth_failure(alert_row(WINDOW_START), patterns)
    assert is_auth_failure(
        alert_row(WINDOW_START, signature="x", category="UNSUCCESSFUL User Privilege Gain"),
        patterns,
    )
    assert not is_auth_failure(
        alert_row(WINDOW_START, signature="ET INFO STUN", category="Misc activity"), patterns
    )
    assert not is_auth_failure(flow_row(WINDOW_START, ATTACKER, "10.10.0.20", 22), patterns)
    custom = AuthBurstParams(signature_patterns=(" Kerberos Pre-Auth ",)).signature_patterns
    assert custom == ("kerberos pre-auth",)


@pytest.mark.parametrize(
    ("signature", "category", "counts"),
    [
        ("ET MALWARE Suspected Brute Ratel CnC Activity (POST)", COMMAND_AND_CONTROL, False),
        ("ET MALWARE GoBrut/StealthWorker Service Bruter CnC Checkin", COMMAND_AND_CONTROL, False),
        ("ET MALWARE Possible GoBruteforcer Payload Retrieval Attempt", TROJAN.upper(), False),
        (
            "ET HUNTING Invalid User-Agent - MSIE 9 on Windows NT 5",
            "Potentially Bad Traffic",
            False,
        ),
        ("GPL MISC CVS invalid user authentication response", "Misc Attack", True),
        ("ET WEB_SERVER Wordpress Login Bruteforcing Detected", "Attempted Recon", True),
        ("ET SCAN Tomcat Auth Brute Force attempt (admin)", "Web Application Attack", True),
        ("GPL SQL sa login failed", "Attempted User Privilege Gain", True),
        ("ET USER_AGENTS Malicious User-Agent (Brute Force Attacks)", "Misc Attack", True),
    ],
)
def test_malware_that_calls_home_is_no_failed_login_whatever_it_is_called(
    signature: str, category: str, counts: bool
) -> None:
    """Twelve check-ins of Brute Ratel were "failed logins" beside the alert of D-006 that knew
    what they are. These are names of signatures in Emerging Threats' free set."""
    row = alert_row(WINDOW_START, signature=signature, category=category)
    assert is_auth_failure(row, AuthBurstParams().signature_patterns) is counts


def test_densest_span_counts_the_busiest_interval() -> None:
    times = [WINDOW_START + timedelta(seconds=s) for s in (0, 10, 20, 200, 205, 210, 215, 900)]
    assert (
        densest_span(times, 30) == 4 and densest_span(times, 5) == 2 and densest_span([], 60) == 0
    )


def test_params_are_bounded() -> None:
    for bad in (
        {"failures": 1},
        {"burst_seconds": 0},
        {"burst_seconds": 3601},
        {"signature_patterns": ()},
        {"signature_patterns": ("",)},
    ):
        with pytest.raises(DetectionError):
            AuthBurstParams(**bad)  # type: ignore[arg-type]


def test_a_burst_at_the_threshold_fires_and_one_under_does_not() -> None:
    detector = AuthBurstDetector(AuthBurstParams(failures=10, burst_seconds=120))
    assert detector.run(_window(_burst(9, 30))) == []
    [hit] = detector.run(_window(_burst(10, 30)))
    assert hit.entity.type is EntityType.src_ip and hit.entity.value == ATTACKER
    assert hit.evidence["failures"] == 10 and hit.evidence["max_burst"] == 10
    assert hit.signal_strength == pytest.approx(1 / 3, abs=1e-4) and hit.confidence == 1.0
    assert hit.evidence["sample_targets"] == ["10.10.0.20:22"] and hit.evidence[
        "signature_ids"
    ] == [2001219]


def test_a_steady_probe_reaches_the_count_but_never_the_burst() -> None:
    """The named hard negative: one failure a minute for ten minutes."""
    detector = AuthBurstDetector()
    steady = [alert_row(WINDOW_START + timedelta(seconds=5 + 60 * i)) for i in range(10)]
    assert detector.run(_window(steady)) == []
    tight = AuthBurstDetector(AuthBurstParams(failures=10, burst_seconds=600))
    [hit] = tight.run(_window(steady))
    assert hit.evidence["max_burst"] == 10


def test_targets_and_categories_are_aggregated_per_source_and_bounded() -> None:
    detector = AuthBurstDetector(AuthBurstParams(failures=10, burst_seconds=120))
    rows = _burst(12, 60, dport=22) + _burst(
        12,
        60,
        dst="10.10.0.31",
        dport=3389,
        sid=2001972,
        signature="ET SCAN RDP Brute Force Login Attempt",
        start=WINDOW_START + timedelta(seconds=3),
    )
    rows += _burst(
        40, 590, src="10.10.0.11", signature="ET INFO STUN", category="Misc activity", sid=1
    )
    [hit] = detector.run(_window(rows))
    assert hit.event_count == 24 and hit.evidence["distinct_targets"] == 2
    assert hit.evidence["sample_targets"] == ["10.10.0.20:22", "10.10.0.31:3389"]
    assert hit.evidence["signature_ids"] == [2001219, 2001972]
    assert hit.evidence["sample_categories"] == ["Attempted Administrator Privilege Gain"]
    assert 0.5 < hit.confidence <= 1.0 and len(hit.samples) == 20
    assert all(len(str(v)) <= 128 for v in hit.evidence.values() if not isinstance(v, list))


def test_the_one_who_guesses_is_named_whichever_side_the_signature_matched() -> None:
    """A refusal is the server's packet, so Suricata writes the server down as the source. Both
    ways of writing it are one burst by one source against one target."""
    detector = AuthBurstDetector()
    asked = [replace(row, direction="to_server") for row in _burst(6, 30)]
    refused = from_the_servers_side(_burst(6, 30, start=WINDOW_START + timedelta(seconds=40)))
    [hit] = detector.run(_window(asked + refused))
    assert hit.entity.value == ATTACKER and hit.event_count == 12
    assert hit.evidence["sample_targets"] == ["10.10.0.20:22"]
    # An alert that does not say which side it saw is read as it always was.
    [unsaid] = detector.run(_window([replace(row, direction=None) for row in _burst(12, 60)]))
    assert unsaid.entity.value == ATTACKER


def test_an_attack_on_a_program_is_not_a_login() -> None:
    """The class of a failed login says "privilege gain", and so do those of three thousand
    signatures for something else: a request that attacks a web server, a page that attacks
    a browser."""
    detector = AuthBurstDetector()
    for category in (
        "Attempted Administrator Privilege Gain",
        "Attempted User Privilege Gain",
        "Successful Administrator Privilege Gain",
    ):
        attack = _burst(40, 60, signature="ET EXPLOIT Apache log4j RCE Attempt", category=category)
        assert detector.run(_window(attack)) == []
        assert detector.run(_window(from_the_servers_side(attack))) == []


def test_a_login_that_only_the_class_calls_unsuccessful_is_one_all_the_same() -> None:
    refusal = _burst(
        12, 60, signature="GPL INFO PCAnywhere", category="Unsuccessful User Privilege Gain"
    )
    [hit] = AuthBurstDetector().run(_window(from_the_servers_side(refusal)))
    assert hit.entity.value == ATTACKER and hit.evidence["sample_targets"] == ["10.10.0.20:22"]


def test_somebody_outside_cannot_have_a_machine_inside_named() -> None:
    """Two kinds of packet name whomever their sender likes: an answer that nobody had asked for,
    and one that came wrapped in another."""
    detector, stranger = AuthBurstDetector(), ip_address("203.0.113.9")
    unasked = [
        replace(row, src_ip=stranger, pkts_toserver=0)
        for row in from_the_servers_side(_burst(12, 60))
    ]
    named = {hit.entity.value for hit in detector.run(_window(unasked))}
    assert named == {str(stranger)}, "whoever sends unasked has opened the conversation"
    outer = stranger, ip_address("10.10.0.20")
    wrapped = [replace(row, wrapped_in=outer) for row in _burst(12, 60)]
    assert detector.run(_window(wrapped)) == []
    ours = replace(_window(wrapped), home=(ip_network(f"{stranger}/32"),))
    assert [hit.entity.value for hit in detector.run(ours)] == [ATTACKER]


def test_an_alert_with_half_its_addresses_is_not_guessed_at() -> None:
    detector = AuthBurstDetector()
    refused = from_the_servers_side(_burst(12, 60))
    assert detector.run(_window([replace(row, dest_ip=None) for row in refused])) == []
    [hit] = detector.run(_window([replace(row, src_ip=None) for row in refused]))
    assert hit.entity.value == ATTACKER and hit.evidence["distinct_targets"] == 0
    [hit] = detector.run(_window([replace(row, src_port=None) for row in refused]))
    assert hit.evidence["sample_targets"] == ["10.10.0.20"]


def test_the_detector_is_pure_and_sorted_by_source() -> None:
    detector = AuthBurstDetector(AuthBurstParams(failures=5, burst_seconds=60))
    rows = _burst(6, 30, src="10.10.0.9") + _burst(6, 30, src="10.10.0.2")
    first = detector.run(_window(rows))
    second = detector.run(_window(list(reversed(rows))))
    assert first == second and [r.entity.value for r in first] == ["10.10.0.2", "10.10.0.9"]
    assert datetime.now(tz=UTC) > WINDOW_START


def test_the_spec_describes_the_rule() -> None:
    spec = AuthBurstDetector().spec
    assert spec.rule_id == "D-002" and spec.version == 2
    assert spec.base_severity == 3 and spec.window_seconds == 600
    assert spec.params["failures"] == 10 and spec.params["burst_seconds"] == 120
    assert "brute" in spec.params["signature_patterns"] and spec.mitre_hint
