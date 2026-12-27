"""When sweeps run without an operator asking (ADR-020).

Two triggers feed the ``detection`` queue besides ``POST /detections/sweeps``:

* the **scheduled sweep**: every ``SWEEP_CADENCE_MINUTES`` the scheduler fires an actor
  that sweeps at least the last ``SWEEP_LOOKBACK_MINUTES`` ending on the cadence grid. Consecutive
  ticks overlap on purpose, so an event that arrives late still meets a sweep; the alert
  dedup key turns the overlap into a no-op rather than a duplicate;
* the **post-ingest sweep**: when a Suricata batch completes, the hours that its lines fall in
  are swept, joined into intervals a single sweep accepts.

Everything here is arithmetic on aware instants; the actors and the route call it.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Collection
from datetime import datetime, timedelta
from typing import Final

from aegisnet.domain.detectors import MAX_WINDOW, window_bucket
from aegisnet.domain.enums import SourceType
from aegisnet.domain.ports import ImportedBatch
from aegisnet.services.detection_service import HOUR_SECONDS, SweepError, validate_interval

RESUME_CRON: Final = "*/5 * * * *"
UPLOAD_PATIENCE: Final = timedelta(minutes=5)
"""How long an accepted upload is left to the worker before it is handed over a second time."""
LONGEST_WAIT: Final = timedelta(hours=1)
"""The most that it then waits for another try, however often it has failed."""
UNCLAIMED_AFTER: Final = timedelta(days=1)
"""How long a file without a batch may lie in the spool: its request was never answered."""

MOST_INTERVALS: Final = 100
"""A file whose lines are scattered over more separate stretches than this is swept by whole days,
so that one upload cannot queue a sweep for every hour of ten years."""


def sweep_cron(cadence_minutes: int) -> str:
    """The five-field cron line for a tick every ``cadence_minutes`` on the hour grid."""
    if cadence_minutes < 1 or 60 % cadence_minutes:
        raise ValueError("the sweep cadence must divide 60 minutes")
    return "* * * * *" if cadence_minutes == 1 else f"*/{cadence_minutes} * * * *"


def baseline_cron(hour: int) -> str:
    """Once a day at ``hour`` on the scheduler's clock."""
    if not 0 <= hour <= 23:
        raise ValueError("the recompute hour must be 0..23")
    return f"0 {hour} * * *"


def is_overdue(accepted: datetime, handed_over: datetime, now: datetime) -> bool:
    """Whether an upload has waited long enough to be handed to the worker again. The wait doubles
    with every time, so one that brings the database down does not do it every five minutes, and
    ends at an hour, so that a disk with room again is noticed."""
    return now - handed_over >= min(max(UPLOAD_PATIENCE, handed_over - accepted), LONGEST_WAIT)


def scheduled_interval(
    now: datetime, *, cadence_minutes: int, lookback_minutes: int
) -> tuple[datetime, datetime]:
    """From a full hour, at least ``lookback_minutes`` back, to ``now`` floored to the cadence
    grid, so two ticks that fire a few seconds apart sweep the same interval.

    A rule with a window of an hour judges hours of the clock. An interval that begins at half past
    ten would show it the second half of that hour as if it were all of it, and the call that
    breaks a rhythm may have been in the first.
    """
    if now.tzinfo is None:
        raise SweepError("the scheduler's clock must be timezone-aware")
    end = window_bucket(now, cadence_minutes * 60)
    start = window_bucket(end - timedelta(minutes=lookback_minutes), HOUR_SECONDS)
    if end - start > MAX_WINDOW:
        start += timedelta(seconds=HOUR_SECONDS)
    validate_interval(start, end)
    return start, end


def post_ingest_intervals(hours: Collection[datetime]) -> list[tuple[datetime, datetime]]:
    """The hours, with neighbours joined into intervals no longer than one sweep accepts.

    Only the hours and not all that lies between them. A connection is filed under its beginning
    and written down at its end, so a minute of a live sensor's log can hold one that was opened a
    month ago, and that is no reason to look at the month again.
    """
    joined = _join(hours, timedelta(seconds=HOUR_SECONDS))
    if len(joined) <= MOST_INTERVALS:
        return joined
    days = {window_bucket(hour, int(MAX_WINDOW.total_seconds())) for hour in hours}
    return _join(days, MAX_WINDOW)


def _join(starts: Collection[datetime], length: timedelta) -> list[tuple[datetime, datetime]]:
    out: list[tuple[datetime, datetime]] = []
    for start in sorted(starts):
        end = start + length
        if out and out[-1][1] == start and end - out[-1][0] <= MAX_WINDOW:
            out[-1] = (out[-1][0], end)
        else:
            out.append((start, end))
    return out


async def sweep_batch(
    batch: ImportedBatch, enqueue: Callable[[datetime, datetime], Awaitable[str]]
) -> list[tuple[datetime, datetime]]:
    """Queue the post-ingest sweeps for a batch that was just imported; returns what was queued.

    They cover every good line of the file and not only the new ones. The others can be what an
    import that was cut off left behind, and no rule has looked at those yet. Where one has, the
    dedup key makes looking again free.
    """
    if batch.source_type is not SourceType.suricata_eve:
        return []
    intervals = post_ingest_intervals(batch.hours)
    for start, end in intervals:
        await enqueue(start, end)
    return intervals
