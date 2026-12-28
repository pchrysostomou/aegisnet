"""Whether the sensors can still be heard, and whether the rules still look (ADR-050).

A queue with nothing in it looks the same on a quiet day and on a day on which the sensor has died.
So a sensor says every ten minutes how it is doing, and whoever reads the queue is told when it does
not.

A report says what the holder of the sensor's token wants it to say. This finds a cable that was
pulled out and a token that ran out. It does not find somebody who has taken the sensor over.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Final

from aegisnet.domain.enums import SensorProblem
from aegisnet.domain.ports import RulesRecord, SensorRecord

SILENT_AFTER: Final = timedelta(hours=1)
"""Six reports that did not come."""
TOKEN_NOTICE: Final = timedelta(days=14)
LONG_ENOUGH: Final = 300
"""Seconds. A sensor that was started a moment ago has not had the time to hear anything, and its
next report is ten minutes away."""
LOST_SHARE: Final = 0.05
"""Suricata puts connections together out of packets, so a lost one can cost a whole record."""
MANY_PACKETS: Final = 1_000
"""Fewer than these say nothing about a share."""


def problems_of(sensor: SensorRecord, now: datetime) -> tuple[SensorProblem, ...]:
    """What is wrong with a sensor, the worst first. One that is not heard has no news about its
    packets, and one without a token cannot be heard."""
    if sensor.expires_at <= now:
        return (SensorProblem.access_ended,)
    found = []
    if now - sensor.heard_at > SILENT_AFTER:
        found.append(SensorProblem.silent)
    else:
        if sensor.refused:
            found.append(SensorProblem.refused)
        report = sensor.report
        if report.seconds >= LONG_ENOUGH:
            if report.packets == 0:
                found.append(SensorProblem.hears_nothing)
            elif report.packets >= MANY_PACKETS and report.lost > LOST_SHARE * report.packets:
                found.append(SensorProblem.loses_packets)
        if report.signatures == 0:
            found.append(SensorProblem.no_signatures)
    if sensor.expires_at - now <= TOKEN_NOTICE:
        found.append(SensorProblem.access_ends_soon)
    return tuple(found)


def have_stopped(rules: RulesRecord, now: datetime, cadence: timedelta) -> bool:
    """Whether the rules have not done their work for so long that somebody has to look."""
    return rules.ran_at is None or now - rules.ran_at > max(SILENT_AFTER, 3 * cadence)
