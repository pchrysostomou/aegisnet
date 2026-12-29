"""D-004 beaconing: the three rhythms it recognises, what it tells apart, the outbound guard
and the allow-lists. The three rhythms come from recorded malware (docs/evaluation.md §9)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime, timedelta
from ipaddress import ip_network
from random import Random
from uuid import uuid4

import pytest

from aegisnet.domain.detectors import (
    BeaconingDetector,
    BeaconingParams,
    DetectionError,
    EventWindow,
    is_internal,
)
from aegisnet.domain.detectors.beaconing import interval_stats
from aegisnet.domain.enums import EventType
from aegisnet.domain.ports import EventRow
from tests.detectors.conftest import WINDOW_START, flow_row

pytestmark = pytest.mark.unit

HOST = "10.10.0.41"
C2 = "198.51.100.7"
WINDOW_END = WINDOW_START + timedelta(hours=1)


def _flow(
    when: datetime,
    dst: str = C2,
    dport: int = 443,
    *,
    src: str = HOST,
    app_proto: str | None = None,
    bytes_out: int = 900,
) -> EventRow:
    base = flow_row(when, src, dst, dport, answered=True, event_id=uuid4())
    return EventRow(
        **{
            **{f: getattr(base, f) for f in base.__dataclass_fields__},
            "app_proto": app_proto,
            "bytes_toserver": bytes_out,
        }
    )


def _beacon(
    interval: float, count: int, *, jitter_pattern: tuple[float, ...] = (0.0,), **kw: object
) -> list[EventRow]:
    rows = []
    when = WINDOW_START + timedelta(seconds=5)
    for i in range(count):
        rows.append(_flow(when, **kw))  # type: ignore[arg-type]
        when += timedelta(seconds=interval * (1 + jitter_pattern[i % len(jitter_pattern)]))
    return rows


def _window(rows: list[EventRow]) -> EventWindow:
    return EventWindow(WINDOW_START, WINDOW_END, tuple(rows))


def _spaced(gaps: Sequence[float], **kw: object) -> list[EventRow]:
    when, rows = WINDOW_START + timedelta(seconds=1), []
    for gap in (0.0, *gaps):
        when += timedelta(seconds=gap)
        rows.append(_flow(when, **kw))  # type: ignore[arg-type]
    return rows


def test_helpers() -> None:
    assert interval_stats([]) == (0.0, 0.0)
    mean, stddev = interval_stats([60.0, 60.0, 60.0])
    assert mean == 60.0 and stddev == 0.0
    assert is_internal("10.0.0.1") and is_internal("192.168.1.1") and is_internal("127.0.0.1")
    assert is_internal("169.254.10.1") and is_internal("100.64.1.1") and is_internal("fe80::1")
    assert not is_internal("198.51.100.7") and not is_internal(
        "203.0.113.9"
    )  # documentation ranges count as external
    assert not is_internal("8.8.8.8")
    ours = (ip_network("203.0.113.0/28"), ip_network("2001:db8:1::/64"))
    assert is_internal("203.0.113.9", ours) and is_internal("2001:db8:1::50", ours)
    assert not is_internal("203.0.113.99", ours) and is_internal("10.0.0.1", ours)


def test_params_are_bounded_and_normalised() -> None:
    for bad in (
        {"min_connections": 2},
        {"max_jitter": 0.0},
        {"min_interval_seconds": 0},
        {"allowed_destinations": ("not-an-ip",)},
        {"allowed_ports": (70000,)},
        {"min_regular_share": 0.5},
        {"min_regular_share": 1.0},
        {"steady_slot_seconds": 30},
        {"steady_min_slots": 2},
        {"steady_min_connections": 2},
        {"steady_max_variation": 0.0},
    ):
        with pytest.raises(DetectionError):
            BeaconingParams(**bad)  # type: ignore[arg-type]
    params = BeaconingParams(
        allowed_destinations=("203.0.113.5", "198.51.100.0/24"), allowed_app_protos=(" NTP ",)
    )
    assert params.allowed_destinations == (
        "203.0.113.5/32",
        "198.51.100.0/24",
    ) and params.allowed_app_protos == ("ntp",)


def test_a_regular_beacon_fires_and_reports_its_interval() -> None:
    detector = BeaconingDetector()
    [hit] = detector.run(_window(_beacon(60, 30, jitter_pattern=(0.02, -0.02))))
    assert hit.entity.value == HOST and hit.evidence["destination"] == f"{C2}:443"
    assert hit.evidence["connections"] == 30 and 58 <= hit.evidence["mean_interval_seconds"] <= 62
    assert hit.evidence["jitter"] < 0.05 and hit.confidence > 0.9 and hit.event_count == 30
    assert hit.evidence["pattern"] == "regular" and hit.evidence["regular_share"] == 1.0
    assert hit.signal_strength == 1.0  # 30 connections, threshold 10, saturates at 3x
    [half] = detector.run(_window(_beacon(60, 15)))
    assert half.signal_strength == 0.5
    assert detector.run(_window(_beacon(60, 9))) == []  # under min_connections


def test_jitter_and_short_intervals_are_guards() -> None:
    detector = BeaconingDetector()
    alternating = _beacon(300, 11, jitter_pattern=(-0.4, 0.4))  # 180 s / 420 s
    assert detector.run(_window(alternating)) == []
    rapid = _beacon(2, 40)  # a burst, not a beacon
    assert detector.run(_window(rapid)) == []


def test_internal_destinations_allowed_ports_protocols_and_networks_are_excluded() -> None:
    detector = BeaconingDetector()
    assert detector.run(_window(_beacon(30, 60, dst="10.10.0.60", dport=9100))) == []
    assert detector.run(_window(_beacon(60, 30, dst="203.0.113.123", dport=123))) == []
    assert detector.run(_window(_beacon(60, 30, app_proto="ntp"))) == []
    listed = BeaconingDetector(BeaconingParams(allowed_destinations=("198.51.100.0/24",)))
    assert listed.run(_window(_beacon(60, 30))) == []
    inclusive = BeaconingDetector(BeaconingParams(include_internal=True))
    assert len(inclusive.run(_window(_beacon(30, 60, dst="10.10.0.60", dport=9100)))) == 1
    shelf = _window(_beacon(30, 60, src="2001:db8:1::41", dst="2001:db8:1::60", dport=445))
    assert len(detector.run(shelf)) == 1
    own = replace(shelf, home=(ip_network("2001:db8:1::/64"),))
    assert detector.run(own) == [], "a disk in the house, over the public address it has there"


def test_a_beat_of_two_connections_is_one_check_in_to_a_silent_server() -> None:
    """IoT-23 36-1: every 11.0 s, refused or unanswered, filed as two connections 3.8 s and
    7.2 s apart. Version 1 saw an alternation and said nothing for 25 hours out of 25."""
    [hit] = BeaconingDetector().run(_window(_spaced([3.8, 7.2] * 40)))
    assert hit.evidence["pattern"] == "regular_pairs"
    assert hit.evidence["mean_interval_seconds"] == 11.0 and hit.evidence["connections"] == 81
    assert hit.confidence > 0.95


def test_a_pair_has_to_be_as_regular_as_a_single_beat() -> None:
    """Adding two independent gaps together hides jitter: 20 % on each becomes 14 % on the
    pair. The bound is tightened by the same factor, so that is still not a beacon."""
    rng = Random(7)
    noisy = [60 * rng.choice((0.8, 1.2)) for _ in range(50)]
    assert BeaconingDetector().run(_window(_spaced(noisy))) == []


def test_a_few_missed_check_ins_do_not_hide_a_beacon() -> None:
    """IoT-23 60-1, second hour: 93 % of the gaps on the beat and a handful far from it."""
    gaps = [30.0] * 50
    gaps[5] = gaps[17] = gaps[31] = 90.0
    [hit] = BeaconingDetector().run(_window(_spaced(gaps)))
    assert hit.evidence["pattern"] == "regular" and hit.evidence["mean_interval_seconds"] == 30.0
    assert hit.evidence["regular_share"] == 0.94 and hit.evidence["jitter"] == 0.0
    assert 0.8 < hit.confidence < 0.9, "less certain than a perfect clock"

    for index in range(0, 50, 4):
        gaps[index] = 90.0
    assert BeaconingDetector().run(_window(_spaced(gaps))) == [], "a quarter missing is no beat"


def test_a_stream_that_never_pauses_is_a_beacon_through_mixed_timeouts() -> None:
    """IoT-23 48-1: a bot calling a dead server through several timeouts, for hours."""
    rng = Random(11)
    timeouts = [rng.choice((2.5, 4.0, 7.2, 8.3, 16.6)) for _ in range(330)]
    detector = BeaconingDetector()
    [hit] = detector.run(_window(_spaced(timeouts)))
    assert hit.evidence["pattern"] == "steady_rate" and hit.confidence == 0.5

    paused = [*timeouts[:120], 700.0, *timeouts[120:240]]
    assert detector.run(_window(_spaced(paused))) == [], "one silent slot"
    short = timeouts[:150]
    assert sum(short) < 1800 and detector.run(_window(_spaced(short))) == [], "under half an hour"
    ramp = [24 * (0.99**index) for index in range(230)]
    assert detector.run(_window(_spaced(ramp))) == [], "a rate that keeps climbing"
    sparse = [rng.choice((9.0, 31.0)) for _ in range(150)]
    assert detector.run(_window(_spaced(sparse))) == [], "too few connections to call a stream"


def test_each_relationship_is_its_own_alert_and_a_neighbouring_address_is_not() -> None:
    """A second beacon must never hide behind the first, which is what one alert per source
    did. Neighbouring addresses of one service are one relationship."""
    rows = _beacon(45, 40, jitter_pattern=(0.05, -0.05))
    rows += _beacon(90, 15, dst="198.51.100.9", jitter_pattern=(0.0,))  # the same /24, tighter
    rows += _beacon(60, 20, dst="203.0.113.9")
    rows += _beacon(60, 20, dst="203.0.113.9", dport=8443)
    rows += _beacon(60, 20, dst="2001:db8:1::5")
    rows += _beacon(60, 20, dst="2001:db8:1:7::9")
    hits = BeaconingDetector().run(_window(rows))
    assert {hit.dedup_scope: hit.event_count for hit in hits} == {
        "198.51.100.0/24:443": 55,
        "203.0.113.0/24:443": 20,
        "203.0.113.0/24:8443": 20,
        "2001:db8:1::/48:443": 40,
    }
    assert {hit.entity.value for hit in hits} == {HOST}
    first = next(hit for hit in hits if hit.dedup_scope.startswith("198"))
    assert first.evidence["destination"] == "198.51.100.9:443", "the steadiest one leads"
    assert first.evidence["beaconing_destinations"] == ["198.51.100.9:443", f"{C2}:443"]


def test_irregular_traffic_beside_a_beacon_is_ignored() -> None:
    rows = _beacon(45, 40, jitter_pattern=(0.05, -0.05))
    gaps = (5, 130, 12, 200, 7, 90, 45, 300)
    when = WINDOW_START + timedelta(seconds=3)
    for i in range(40):
        if when >= WINDOW_END:
            break
        rows.append(_flow(when, dst=f"203.0.113.{100 + i % 7}"))
        when += timedelta(seconds=gaps[i % len(gaps)])
    [hit] = BeaconingDetector().run(_window(rows))
    assert hit.evidence["destination"] == f"{C2}:443" and hit.event_count == 40


def test_one_relationship_has_one_key_for_the_whole_day() -> None:
    def key(offset: timedelta) -> str:
        rows = [
            replace(row, id=uuid4(), event_time=row.event_time + offset) for row in _beacon(60, 20)
        ]
        window = EventWindow(WINDOW_START + offset, WINDOW_END + offset, tuple(rows))
        [hit] = BeaconingDetector().run(window)
        return hit.dedup_key

    today = key(timedelta(0))
    assert today == f"D-004:src_ip={HOST}:198.51.100.0/24:443:2026-09-01T00:00:00+00:00"
    assert key(timedelta(hours=13)) == today
    assert key(timedelta(hours=14)) != today, "the next UTC day is told again"


def test_purity_and_the_spec() -> None:
    detector = BeaconingDetector()
    rows = _beacon(60, 20)
    assert detector.run(_window(rows)) == detector.run(_window(list(reversed(rows))))
    spec = detector.spec
    assert spec.rule_id == "D-004" and spec.window_seconds == 3600 and spec.base_severity == 4
    assert spec.params["min_connections"] == 10 and 123 in spec.params["allowed_ports"]
    assert any(r.event_type is EventType.flow for r in rows)
