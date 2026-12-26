"""When sweeps run without an operator asking (ADR-020).

Two triggers feed the ``detection`` queue besides ``POST /detections/sweeps``:

* the **scheduled sweep**: every ``SWEEP_CADENCE_MINUTES`` the scheduler fires an actor
  that sweeps the last ``SWEEP_LOOKBACK_MINUTES`` ending on the cadence grid. Consecutive
  ticks overlap on purpose, so an event that arrives late still meets a sweep; the alert
  dedup key turns the overlap into a no-op rather than a duplicate;
* the **post-ingest sweep**: when a Suricata batch completes, the hours that its file covers
  are swept, split into intervals a single sweep accepts.

Everything here is arithmetic on aware instants; the actors and the route call it.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta

from aegisnet.domain.detectors import MAX_WINDOW, window_bucket
from aegisnet.domain.enums import SourceType
from aegisnet.domain.ports import ImportedBatch
from aegisnet.services.detection_service import HOUR_SECONDS, SweepError, validate_interval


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


def scheduled_interval(
    now: datetime, *, cadence_minutes: int, lookback_minutes: int
) -> tuple[datetime, datetime]:
    """``[end - lookback, end)`` where ``end`` is ``now`` floored to the cadence grid, so
    two ticks that fire a few seconds apart sweep the same interval."""
    if now.tzinfo is None:
        raise SweepError("the scheduler's clock must be timezone-aware")
    end = window_bucket(now, cadence_minutes * 60)
    start = end - timedelta(minutes=lookback_minutes)
    validate_interval(start, end)
    return start, end


def post_ingest_intervals(first: datetime, last: datetime) -> list[tuple[datetime, datetime]]:
    """Hour-aligned intervals covering every event time in ``[first, last]``, each no longer
    than one sweep accepts. The end is the hour *after* ``last`` so an event sitting on the
    hour is inside a half-open interval."""
    if last < first:
        raise ValueError("the span's last instant precedes its first")
    start = window_bucket(first, HOUR_SECONDS)
    end = window_bucket(last, HOUR_SECONDS) + timedelta(seconds=HOUR_SECONDS)
    out: list[tuple[datetime, datetime]] = []
    cursor = start
    while cursor < end:
        stop = min(cursor + MAX_WINDOW, end)
        out.append((cursor, stop))
        cursor = stop
    return out


async def sweep_batch(
    batch: ImportedBatch, enqueue: Callable[[datetime, datetime], Awaitable[str]]
) -> list[tuple[datetime, datetime]]:
    """Queue the post-ingest sweeps for a batch that was just imported; returns what was queued.

    They cover every good line of the file and not only the new ones. The others can be what an
    import that was cut off left behind, and no rule has looked at those yet. Where one has, the
    dedup key makes looking again free.
    """
    if batch.source_type is not SourceType.suricata_eve or batch.covers is None:
        return []
    intervals = post_ingest_intervals(*batch.covers)
    for start, end in intervals:
        await enqueue(start, end)
    return intervals
