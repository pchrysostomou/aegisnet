"""When a sensor needs somebody to look at it, and when the rules do (ADR-050)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from aegisnet.domain.enums import SensorProblem
from aegisnet.domain.ports import RulesRecord, SensorRecord, SensorReport
from aegisnet.domain.sensors import have_stopped, problems_of

pytestmark = pytest.mark.unit

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)
MINUTE = timedelta(minutes=1)
DAY = timedelta(days=1)


def problems(
    *,
    silent_for: timedelta = MINUTE,
    token_for: timedelta = 60 * DAY,
    refused: bool = False,
    **counted: int,
) -> list[str]:
    report = {"seconds": 600, "packets": 50_000, "lost": 0, "signatures": 53_754}
    sensor = SensorRecord(
        id=uuid4(),
        name="sensor-1",
        expires_at=NOW + token_for,
        heard_at=NOW - silent_for,
        reported_at=NOW - silent_for,
        report=SensorReport(**{**report, "signatures_failed": 0, **counted}),
        refused=refused,
    )
    return [problem.value for problem in problems_of(sensor, NOW)]


def test_a_sensor_that_is_heard_and_loses_little_has_none() -> None:
    assert problems() == []
    assert problems(silent_for=60 * MINUTE, lost=2_500, signatures=10, signatures_failed=40) == []


def test_after_an_hour_a_sensor_counts_as_silent_whatever_it_said_last() -> None:
    assert problems(silent_for=61 * MINUTE) == ["silent"]
    assert problems(silent_for=9 * DAY, packets=0, signatures=0) == ["silent"]


def test_a_sensor_can_be_heard_and_hear_nothing_itself() -> None:
    assert problems(packets=0) == ["hears_nothing"]
    assert problems(packets=1) == []


def test_a_sensor_can_be_heard_and_nothing_of_it_taken() -> None:
    assert problems(refused=True) == ["refused"]
    assert problems(refused=True, packets=0) == ["refused", "hears_nothing"]
    assert problems(refused=True, silent_for=DAY) == ["silent"], "it has sent nothing to refuse"


def test_lost_packets_count_as_a_share_of_enough_of_them() -> None:
    assert problems(packets=1_000, lost=51) == ["loses_packets"]
    assert problems(packets=1_000, lost=50) == []
    assert problems(packets=999, lost=500) == []


def test_the_first_minutes_after_a_start_say_nothing_about_packets() -> None:
    """The report that follows a reboot covered 32 seconds without a packet, and for ten minutes the
    queue told somebody who had just set the sensor up to look at its cable."""
    assert problems(seconds=32, packets=0) == []
    assert problems(seconds=299, packets=1_000, lost=1_000) == []
    assert problems(seconds=300, packets=0) == ["hears_nothing"]
    assert problems(seconds=32, packets=0, signatures=0) == ["no_signatures"]


def test_without_signatures_two_of_the_rules_are_blind() -> None:
    assert problems(packets=0, signatures=0) == ["hears_nothing", "no_signatures"]


def test_the_end_of_the_token_is_told_two_weeks_ahead() -> None:
    assert problems(token_for=14 * DAY) == ["access_ends_soon"]
    assert problems(token_for=14 * DAY + MINUTE) == []
    assert problems(token_for=MINUTE, silent_for=DAY) == ["silent", "access_ends_soon"]
    assert problems(token_for=timedelta(0), silent_for=DAY, packets=0) == ["access_ended"]


def test_every_problem_can_be_found() -> None:
    seen = {
        *problems(silent_for=DAY),
        *problems(packets=0, signatures=0, token_for=DAY),
        *problems(lost=50_000, refused=True),
        *problems(token_for=-DAY),
    }
    assert seen == {problem.value for problem in SensorProblem}


@pytest.mark.parametrize(
    ("ran", "cadence", "stopped"),
    [
        (None, 10, True),
        (60 * MINUTE, 10, False),
        (61 * MINUTE, 10, True),
        (61 * MINUTE, 60, False),
        (181 * MINUTE, 60, True),
    ],
)
def test_the_rules_have_stopped_when_several_runs_are_missing(
    ran: timedelta | None, cadence: int, stopped: bool
) -> None:
    rules = RulesRecord(None if ran is None else NOW - ran, None)
    assert have_stopped(rules, NOW, cadence * MINUTE) is stopped
