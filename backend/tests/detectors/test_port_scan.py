"""D-001 port scan: thresholds, the connection-count guard, what counts outside the network,
samples, purity."""

from __future__ import annotations

import random
from dataclasses import replace
from datetime import timedelta
from ipaddress import ip_network

import pytest

from aegisnet.domain.detectors import (
    DetectionError,
    EntityType,
    EventWindow,
    PortScanDetector,
    PortScanParams,
    SampleRole,
)
from aegisnet.domain.enums import EventType
from aegisnet.domain.ports import EventRow
from tests.detectors.conftest import WINDOW_END, WINDOW_START, flow_row

pytestmark = pytest.mark.unit

SCANNER = "10.10.0.99"


def _rows(
    targets: list[tuple[str, int]],
    *,
    src: str = SCANNER,
    answered: bool = False,
    refused: bool = False,
) -> list[EventRow]:
    return [
        flow_row(
            WINDOW_START + timedelta(seconds=i),
            src,
            host,
            port,
            answered=answered,
            refused=refused,
        )
        for i, (host, port) in enumerate(targets)
    ]


def _window(rows: list[EventRow]) -> EventWindow:
    return EventWindow(WINDOW_START, WINDOW_END, tuple(rows))


def test_params_are_bounded() -> None:
    PortScanParams(distinct_ports=2, distinct_hosts=2, min_flows=2)
    for bad in ({"distinct_ports": 1}, {"distinct_hosts": 100_001}, {"min_flows": 0}):
        with pytest.raises(DetectionError):
            PortScanParams(**bad)  # type: ignore[arg-type]


def test_vertical_and_horizontal_thresholds_are_inclusive() -> None:
    detector = PortScanDetector(PortScanParams(distinct_ports=20, distinct_hosts=15, min_flows=5))
    just_under = _rows([("10.10.0.20", p) for p in range(1, 20)])
    assert detector.run(_window(just_under)) == []
    vertical = _rows([("10.10.0.20", p) for p in range(1, 21)])
    [hit] = detector.run(_window(vertical))
    assert hit.entity.type is EntityType.src_ip and hit.entity.value == SCANNER
    assert hit.evidence["distinct_dest_ports"] == 20 and hit.evidence["distinct_dest_hosts"] == 1
    horizontal_under = _rows([(f"10.10.0.{h}", 445) for h in range(101, 115)])
    assert detector.run(_window(horizontal_under)) == []
    horizontal = _rows([(f"10.10.0.{h}", 445) for h in range(101, 116)])
    [hit] = detector.run(_window(horizontal))
    assert hit.evidence["distinct_dest_hosts"] == 15 and hit.evidence["distinct_targets"] == 15


def test_many_connections_to_one_target_never_count() -> None:
    """The named hard negative: a backup client, 500 flows, one (host, port)."""
    detector = PortScanDetector()
    busy = _rows([("10.10.0.20", 22)] * 500, src="10.10.0.31", answered=True)
    assert detector.run(_window(busy)) == []


def test_browsing_is_not_a_scan_and_a_worm_is() -> None:
    """A page opens connections to dozens of servers. The first version called each person who
    browsed a scanner: 25 alerts in four hours on three ordinary computers."""
    detector = PortScanDetector()
    servers = [(f"198.51.100.{1 + index}", 443) for index in range(60)]
    browsing = _rows(servers * 4, answered=True) + _rows([("203.0.113.9", 443)] * 5)
    assert detector.run(_window(browsing)) == []
    inside = [(f"10.10.0.{1 + index}", 445) for index in range(60)]
    [hit] = detector.run(_window(_rows(inside, answered=True)))
    assert hit.evidence["distinct_dest_hosts"] == 60, "nobody browses sixty of their neighbours"
    assert hit.confidence == 0.5
    own = _window(_rows([(f"203.0.113.{1 + index}", 445) for index in range(60)], answered=True))
    assert detector.run(own) == [], "nobody has said whose these are"
    [hit] = detector.run(replace(own, home=(ip_network("203.0.113.0/24"),)))
    assert hit.evidence["distinct_dest_hosts"] == 60, "neighbours with public addresses"

    for outcome in ({}, {"refused": True}):
        [hit] = detector.run(_window(_rows([(host, 23) for host, _ in servers], **outcome)))
        assert hit.evidence["distinct_dest_hosts"] == 60 and hit.confidence == 1.0


def test_a_server_that_answered_once_is_no_part_of_a_scan() -> None:
    """Outside, a target counts when every attempt at it failed. What the evidence and the
    samples hold is the scan, not the browsing that went on beside it."""
    detector = PortScanDetector()
    dead = _rows([(f"203.0.113.{1 + index}", 23) for index in range(30)])
    alive = _rows([(f"198.51.100.{1 + index}", 443) for index in range(40)] * 2, answered=True)
    flaky = _rows([("192.0.2.80", 80)] * 9) + _rows([("192.0.2.80", 80)], answered=True)
    [hit] = detector.run(_window(dead + alive + flaky))
    assert hit.evidence["distinct_targets"] == hit.evidence["flows"] == hit.event_count == 30
    assert hit.evidence["sample_dest_ports"] == [23]
    assert {sample.event_id for sample in hit.samples} <= {row.id for row in dead}


def test_a_scan_has_the_shape_of_one() -> None:
    """One port on many hosts, or many ports on one. A file-sharing client reaches hundreds of
    peers, each on a port of its own, and a third of them are gone."""
    detector = PortScanDetector()
    peers = [(f"203.0.113.{1 + index % 250}", 20_000 + index) for index in range(200)]
    assert detector.run(_window(_rows(peers))) == []
    [hit] = detector.run(_window(_rows([*peers, *((h, 51413) for h, _ in peers[:15])])))
    assert hit.evidence["distinct_dest_hosts"] == 15 and hit.evidence["distinct_dest_ports"] == 2
    assert hit.evidence["sample_dest_ports"][0] == 51413, "the port that was scanned comes first"


def test_an_old_conversation_is_no_attempt_and_a_scan_without_an_opening_is() -> None:
    """A database that speaks first on twenty-five connections older than the sensor looks like
    a visit to twenty-five ports of its client. The sizes are the ones Suricata wrote down."""
    detector = PortScanDetector()
    ports = _rows([("10.10.0.23", 50_001 + 7 * index) for index in range(25)], src="10.10.0.5")
    unopened = [replace(row, tcp_flags_toserver=0, tcp_flags_toclient=0) for row in ports]
    talk = {"pkts_toserver": 6, "bytes_toserver": 384, "pkts_toclient": 6, "bytes_toclient": 354}
    assert detector.run(_window([replace(row, **talk) for row in unopened])) == []

    probe = {"pkts_toserver": 1, "bytes_toserver": 54, "pkts_toclient": 1, "bytes_toclient": 54}
    probes = [replace(row, **probe) for row in unopened]
    [hit] = detector.run(_window(probes))
    assert hit.evidence["distinct_dest_ports"] == 25, "a FIN, NULL, Xmas or ACK scan"

    # The database gives up twenty-five connections that nobody used for an hour.
    assert detector.run(_window([replace(row, src_port=1433) for row in probes])) == []
    # A scan that comes from the port of a service to get past a firewall loses the high ports.
    disguised = [
        replace(row, src_port=53, dest_port=port)
        for row, port in zip(probes, [*range(1, 23), 50_001, 50_002, 50_003], strict=True)
    ]
    [hit] = detector.run(_window(disguised))
    assert hit.evidence["distinct_dest_ports"] == 22


FILE_PORTS = [50_000 + 13 * index for index in range(25)]


def _login() -> EventRow:
    [row] = _rows([("10.10.0.5", 21)], answered=True)
    return replace(row, app_proto="ftp")


def test_a_camera_that_stores_its_pictures_over_ftp_is_no_scanner() -> None:
    """Each file travels to a port that the two agreed on a moment before, and the sensor names
    most of those connections, not all. In active mode it is the server that calls."""
    detector = PortScanDetector()
    for source, target in ((SCANNER, "10.10.0.5"), ("10.10.0.5", SCANNER)):
        files = _rows([(target, port) for port in FILE_PORTS], src=source, answered=True)
        [hit] = detector.run(_window(files))
        assert hit.evidence["distinct_dest_ports"] == 25, "nothing says that these are files"
        assert detector.run(_window([replace(files[0], app_proto="ftp-data"), *files[1:]])) == []
        assert detector.run(_window([_login(), *files])) == []


@pytest.mark.parametrize(
    ("host", "ports", "answered"),
    [
        ("10.10.0.5", FILE_PORTS, False),
        ("10.10.0.5", [port % 1000 + 1 for port in FILE_PORTS], True),
        ("10.10.0.6", FILE_PORTS, True),
    ],
    ids=["doors that stay shut", "ports of well-known services", "another machine"],
)
def test_an_ftp_login_hides_no_scan(host: str, ports: list[int], answered: bool) -> None:
    tried = _rows([(host, port) for port in ports], answered=answered)
    [hit] = PortScanDetector().run(_window([_login(), *tried]))
    assert hit.evidence["distinct_dest_ports"] >= 25


def test_only_what_counts_brings_a_scan_over_the_least_number_of_connections() -> None:
    """Fifteen dead hosts tried once each are under it, however busy the machine is besides."""
    detector = PortScanDetector()
    dead = [(f"203.0.113.{1 + index}", 445) for index in range(15)]
    busy = _rows([("198.51.100.7", 443)] * 200, answered=True)
    assert detector.run(_window(_rows(dead) + busy)) == []
    [hit] = detector.run(_window(_rows(dead * 2) + busy))
    assert hit.evidence["distinct_dest_hosts"] == 15 and hit.evidence["flows"] == 30


def test_min_flows_and_non_flow_events_are_respected() -> None:
    detector = PortScanDetector(PortScanParams(distinct_ports=5, distinct_hosts=5, min_flows=20))
    few = _rows([("10.10.0.20", p) for p in range(1, 11)])  # 10 distinct ports, 10 flows
    assert detector.run(_window(few)) == []
    alerts = [
        flow_row(WINDOW_START, SCANNER, "10.10.0.20", p, event_type=EventType.alert)
        for p in range(1, 41)
    ]
    assert detector.run(_window(alerts)) == []


def test_a_source_that_is_no_scanner_does_not_hide_the_next_one() -> None:
    """They are judged one after another, in the order of their addresses."""
    one_target = _rows([("10.10.0.20", 22)] * 30, src="10.10.0.11")
    too_few = _rows([("10.10.0.20", p) for p in range(1, 20)], src="10.10.0.12")
    too_narrow = _rows(
        [(f"10.10.0.{host}", port) for host in range(20, 28) for port in (22, 80, 443)],
        src="10.10.0.13",
    )
    scan = _rows([("10.10.0.20", p) for p in range(1, 41)])
    detector = PortScanDetector(PortScanParams(distinct_ports=20, distinct_hosts=15, min_flows=20))
    [hit] = detector.run(_window(one_target + too_few + too_narrow + scan))
    assert hit.entity.value == SCANNER


def test_a_connection_without_a_port_is_no_target() -> None:
    pings = [
        replace(row, src_port=None, dest_port=None, proto="ICMP")
        for row in _rows([(f"10.10.0.{host}", 0) for host in range(101, 141)])
    ]
    assert PortScanDetector().run(_window(pings)) == []


def test_signal_confidence_samples_and_evidence_shape() -> None:
    detector = PortScanDetector(PortScanParams(distinct_ports=10, distinct_hosts=10, min_flows=10))
    unanswered = _rows([("10.10.0.20", p) for p in range(1, 31)])  # 3x the threshold
    answered = _rows([("10.10.0.21", p) for p in range(1, 11)], src="10.10.0.5", answered=True)
    results = detector.run(_window(unanswered + answered))
    assert [r.entity.value for r in results] == ["10.10.0.5", SCANNER]  # sorted by source
    scan = results[1]
    assert scan.signal_strength == 1.0 and scan.confidence == 1.0
    probe = results[0]
    assert probe.signal_strength == pytest.approx(1 / 3, abs=1e-4) and probe.confidence == 0.5
    assert scan.event_count == 30 and len(scan.samples) == 20
    roles = [s.role for s in scan.samples]
    assert roles[0] is SampleRole.first and roles[1] is SampleRole.last
    assert set(roles[2:]) == {SampleRole.sample}
    assert scan.first_seen == WINDOW_START and scan.last_seen == WINDOW_START + timedelta(
        seconds=29
    )
    assert scan.dedup_key == f"D-001:src_ip={SCANNER}:{WINDOW_START.isoformat()}"
    assert scan.evidence["sample_dest_ports"] == list(range(1, 21))
    assert scan.evidence["threshold_ports"] == 10 and scan.evidence["unanswered_flows"] == 30
    assert "payload" not in scan.evidence and all(
        not isinstance(v, str) or len(v) <= 128 for v in scan.evidence.values()
    )


def test_the_detector_is_pure_and_order_independent() -> None:
    detector = PortScanDetector()
    rows = _rows([(f"10.10.0.{h}", p) for h in range(101, 121) for p in (22, 3389)])
    shuffled = list(rows)
    random.Random(1).shuffle(shuffled)
    first = detector.run(_window(rows))
    second = detector.run(_window(shuffled))
    assert first == second and len(first) == 1
    assert detector.run(_window(rows)) == first  # no state between runs


def test_the_spec_describes_the_rule() -> None:
    spec = PortScanDetector().spec
    assert spec.rule_id == "D-001" and spec.version == 2 and spec.base_severity == 3
    assert spec.window_seconds == 600
    assert spec.params == {"distinct_ports": 20, "distinct_hosts": 15, "min_flows": 20}
    assert "distinct (host, port)" in spec.description and spec.mitre_hint
