"""D-004 beaconing: the timer it looks for, the door that never opens, what it tells apart, the
outbound guard and the allow-lists. The shapes come from malware recorded packet by packet and
read through the project's own sensor (docs/evaluation.md §9)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime, timedelta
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
from aegisnet.domain.detectors.beaconing import among_others_rhythm, interval_stats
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


def _attempts(gaps: Sequence[float], *, refused: bool = False) -> list[EventRow]:
    """Attempts at a server that is silent or turns them away."""
    when, rows = WINDOW_START + timedelta(seconds=1), []
    for gap in (0.0, *gaps):
        when += timedelta(seconds=gap)
        rows.append(flow_row(when, HOST, C2, 8080, refused=refused, event_id=uuid4()))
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


def test_params_are_bounded_and_normalised() -> None:
    for bad in (
        {"min_connections": 2},
        {"max_jitter": 0.0},
        {"min_interval_seconds": 0},
        {"allowed_destinations": ("not-an-ip",)},
        {"allowed_ports": (70000,)},
        {"min_regular_share": 0.5},
        {"min_regular_share": 1.0},
        {"among_others_min_share": 0.0},
        {"among_others_max_missed": 0.5},
        {"unanswered_min_attempts": 2},
        {"unanswered_min_slots": 0},
        {"unanswered_min_slots": 13},
        {"unanswered_min_share": 0.0},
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


def test_a_timer_that_starts_when_the_last_connection_ends() -> None:
    """IoT-23 49-1: a bot that sleeps 15 s once an attempt is over. Lost packets make attempts
    last up to 15 s, so the starts keep no time at all: nine hours, none of them recognised."""
    rng = Random(5)
    when, rows = WINDOW_START + timedelta(seconds=1), []
    for _ in range(120):
        lasted = rng.choice((0.0, 0.0, 1.0, 3.0, 7.0, 15.0))
        rows.append(replace(_flow(when), flow_end=when + timedelta(seconds=lasted)))
        when += timedelta(seconds=lasted + 15)
    [hit] = BeaconingDetector().run(_window(rows))
    assert hit.evidence["pattern"] == "regular_pauses" and hit.confidence == 1.0
    assert hit.evidence["mean_interval_seconds"] == 15.0 and hit.evidence["connections"] == 120

    unknown = [replace(row, flow_end=None) for row in rows]
    assert BeaconingDetector().run(_window(unknown)) == [], "without the ends there is no timer"
    overlapping = [
        replace(row, flow_end=row.event_time + timedelta(minutes=10)) for row in rows[:60]
    ]
    assert BeaconingDetector().run(_window(overlapping)) == [], "no pause, no timer"


def _among(others: int, *, beats: list[int] | None = None, seed: int = 4) -> list[EventRow]:
    """A check-in every 300 s, and other connections to the same server wherever they fall."""
    rng, start = Random(seed), WINDOW_START + timedelta(seconds=20)
    seconds = [300.0 * index + rng.uniform(-1, 1) for index in (beats or range(12))]
    seconds += [rng.uniform(0, 3300) for _ in range(others)]
    return [_flow(start + timedelta(seconds=second)) for second in sorted(seconds)]


def test_a_check_in_that_opens_a_second_connection_is_still_a_timer() -> None:
    """CTU-13 scenario 54: a bot asks its server for work every 300 s and connects again half a
    minute later to report. The gaps say 35, 265, 35, 265, and a few stray connections were
    enough to hide it: version 2 recognised 2 of its 14 hours."""
    [hit] = BeaconingDetector().run(_window(_spaced([35.0, 265.0] * 11 + [35.0])))
    assert hit.evidence["pattern"] == "regular_among_others" and hit.confidence == 0.75
    assert hit.evidence["mean_interval_seconds"] == 300.0 and hit.evidence["jitter"] == 0.0
    assert hit.evidence["regular_share"] == 0.5 and hit.evidence["connections"] == 24

    [hit] = BeaconingDetector().run(_window(_among(18)))
    assert hit.evidence["pattern"] == "regular_among_others" and hit.evidence["connections"] == 30
    assert abs(hit.evidence["mean_interval_seconds"] - 300) < 1 and hit.confidence == 0.7


@pytest.mark.parametrize(
    ("others", "beats", "found", "why"),
    [
        (18, [*range(5), *range(6, 12)], True, "one beat of twelve is missing"),
        (18, [*range(4), 5, 6, *range(8, 12)], False, "two beats of twelve are missing"),
        (24, None, True, "one connection in three keeps the time"),
        (26, None, False, "fewer than one in three do"),
        (18, list(range(9)), False, "nine beats are too few, and they end with the hour half over"),
    ],
)
def test_how_much_of_the_hour_the_timer_has_to_account_for(
    others: int, beats: list[int] | None, found: bool, why: str
) -> None:
    results = BeaconingDetector().run(_window(_among(others, beats=beats)))
    assert [hit.evidence["pattern"] for hit in results] == ["regular_among_others"] * found, why


def test_a_busy_hour_is_not_searched_for_coincidences() -> None:
    """With 120 connections an hour some connection is always near the next beat, whatever the
    period. A tolerance of 5 % of the period found a timer in 145 of 150 such hours; one that
    shrinks as the hour fills up found none in ten thousand."""
    rng, detector = Random(20261227), BeaconingDetector()
    for connections in (30, 60, 120, 240, 400):
        for _ in range(12):
            moments = sorted(rng.uniform(0, 3599) for _ in range(connections))
            rows = [_flow(WINDOW_START + timedelta(seconds=moment)) for moment in moments]
            assert detector.run(_window(rows)) == [], connections


def test_the_search_ends_whatever_the_parameters_allow() -> None:
    """Each beat has to be later than the one before it. Written without that, the search went
    round and round between two connections and a sweep never came back."""
    rng, found = Random(9), 0
    loosest = BeaconingParams(max_jitter=1.0, among_others_max_missed=0.49, min_connections=3)
    for _ in range(60):
        starts = sorted(rng.choice((rng.uniform(0, 3600), 600.0)) for _ in range(40))
        found += among_others_rhythm(starts, loosest) is not None
    assert found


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


def test_a_door_that_never_opens_is_a_beacon_without_a_rhythm() -> None:
    """IoT-23 7-1 and 34-1: the server is gone, and the bot goes on for hours at random."""
    rng = Random(11)
    waits = [rng.choice((2.5, 4.0, 7.2, 8.3, 16.6)) for _ in range(120)]
    detector = BeaconingDetector()
    for refused in (False, True):
        [hit] = detector.run(_window(_attempts(waits, refused=refused)))
        assert hit.evidence["pattern"] == "unanswered" and hit.confidence == 1.0
        assert hit.evidence["unanswered_connections"] == hit.evidence["connections"] == 121
    assert detector.run(_window(_spaced(waits))) == [], "the same waits, and a server that answers"

    assert detector.run(_window(_attempts([60.0 * rng.uniform(1, 5) for _ in range(13)]))) == []
    burst = _attempts([rng.uniform(0.1, 9) for _ in range(40)])
    assert detector.run(_window(burst)) == [], "a page that will not load, asked for in one go"


def test_a_server_that_sometimes_answers_is_still_a_door_mostly_shut() -> None:
    rng = Random(3)
    waits = [rng.uniform(5, 50) for _ in range(99)]
    detector = BeaconingDetector()

    def mixed(answered: int) -> list[EventRow]:
        failed, spoken = _attempts(waits), _spaced(waits, dport=8080)
        return [*spoken[:answered], *failed[answered:]]

    [hit] = detector.run(_window(mixed(40)))
    assert hit.evidence["unanswered_connections"] == 60 and hit.confidence == 0.6
    [hit] = detector.run(_window(mixed(70)))
    assert hit.evidence["unanswered_connections"] == 30 and hit.confidence == 0.5
    assert detector.run(_window(mixed(71))) == [], "fewer than three in ten"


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
    assert spec.version == 3 and spec.params["unanswered_min_attempts"] == 15
    assert spec.params["min_connections"] == 10 and 123 in spec.params["allowed_ports"]
    assert any(r.event_type is EventType.flow for r in rows)
