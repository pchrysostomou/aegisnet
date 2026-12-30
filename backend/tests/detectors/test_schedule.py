"""ADR-020: the scheduled sweep's arithmetic, the post-ingest intervals, the periodic
actors' registration, and the broker carrying the periodiq middleware. ADR-045: when an upload
that is still waiting is handed over again."""

from __future__ import annotations

import importlib
import signal
import subprocess
import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from pathlib import Path
from uuid import UUID

import dramatiq
import pytest
import yaml
from dramatiq.brokers.stub import StubBroker
from periodiq import PeriodiqMiddleware

from aegisnet.adapters.queue import broker as broker_module
from aegisnet.adapters.queue.names import (
    DETECTION_QUEUE,
    INGEST_QUEUE,
    NIGHTLY_BASELINES_ACTOR,
    NIGHTLY_RETENTION_ACTOR,
    RESUME_UPLOADS_ACTOR,
    SCHEDULED_SWEEP_ACTOR,
)
from aegisnet.domain.detectors import default_detectors
from aegisnet.domain.enums import IngestStatus, SourceType
from aegisnet.domain.ports import BatchCounts, ImportedBatch
from aegisnet.services.detection_service import SweepError
from aegisnet.services.schedule import (
    baseline_cron,
    is_overdue,
    post_ingest_intervals,
    scheduled_interval,
    sweep_batch,
    sweep_cron,
)
from tests.conftest import REPO_ROOT, make_settings

pytestmark = pytest.mark.unit

T = datetime(2026, 9, 5, 12, 34, 56, tzinfo=UTC)


def test_cron_lines_follow_the_settings() -> None:
    assert sweep_cron(10) == "*/10 * * * *"
    assert sweep_cron(1) == "* * * * *"
    assert sweep_cron(60) == "*/60 * * * *"
    assert baseline_cron(2) == "0 2 * * *"
    with pytest.raises(ValueError, match="divide 60"):
        sweep_cron(7)
    with pytest.raises(ValueError, match=r"0\.\.23"):
        baseline_cron(24)


def test_scheduled_interval_ends_on_the_cadence_grid_and_looks_back() -> None:
    start, end = scheduled_interval(T, cadence_minutes=10, lookback_minutes=60)
    assert end == datetime(2026, 9, 5, 12, 30, tzinfo=UTC)
    assert start == datetime(2026, 9, 5, 11, tzinfo=UTC)
    # Two ticks a few seconds apart sweep the same interval; dedup makes the overlap free.
    assert scheduled_interval(
        T + timedelta(seconds=40), cadence_minutes=10, lookback_minutes=60
    ) == (
        start,
        end,
    )


def test_a_scheduled_sweep_shows_no_rule_an_hour_without_its_beginning() -> None:
    """Every rule's windows begin with the hour, so an interval that begins there cuts none."""
    assert all(3600 % detector.spec.window_seconds == 0 for detector in default_detectors())
    for lookback in (10, 60, 90, 1440):
        for minute in range(0, 24 * 60, 5):
            now = T.replace(hour=0, minute=0) + timedelta(minutes=minute)
            start, end = scheduled_interval(now, cadence_minutes=10, lookback_minutes=lookback)
            assert (start.minute, start.second) == (0, 0)
            assert end - start <= timedelta(hours=24)
            assert end - start >= min(timedelta(minutes=lookback), timedelta(hours=23))


def test_scheduled_interval_refuses_a_naive_clock() -> None:
    with pytest.raises(SweepError):
        scheduled_interval(T.replace(tzinfo=None), cadence_minutes=10, lookback_minutes=60)


def _hours(*numbers: int) -> set[datetime]:
    """Counted from an hour that begins no day, because nothing says that a file does."""
    return {FIVE + timedelta(hours=number) for number in numbers}


FIVE = datetime(2026, 9, 1, 5, 0, tzinfo=UTC)


def test_post_ingest_intervals_join_neighbours_and_split_at_the_sweep_maximum() -> None:
    assert post_ingest_intervals(_hours(1, 0)) == [(FIVE, FIVE + timedelta(hours=2))]
    assert post_ingest_intervals([]) == []
    intervals = post_ingest_intervals(_hours(*range(52)))
    assert [end - start for start, end in intervals] == [
        timedelta(days=1),
        timedelta(days=1),
        timedelta(hours=4),
    ]
    assert intervals[0][0] == FIVE and intervals[-1][1] == FIVE + timedelta(hours=52)
    for (_, end), (start, _) in pairwise(intervals):
        assert end == start


def test_a_connection_that_was_open_for_a_month_does_not_bring_the_month_back() -> None:
    """It is filed under its beginning and written down at its end, next to what the last minute
    held. Sweeping all that lies between took thirty sweeps of a day each."""
    hour = timedelta(hours=1)
    assert post_ingest_intervals(_hours(0, 720)) == [
        (FIVE, FIVE + hour),
        (FIVE + 720 * hour, FIVE + 721 * hour),
    ]


def test_a_file_scattered_over_ten_years_is_swept_by_the_day() -> None:
    """An upload may name any hour of ten years. It cannot queue a sweep for each of them."""
    at_most = post_ingest_intervals(_hours(*range(0, 200, 2)))
    assert len(at_most) == 100 and at_most[0] == (FIVE, FIVE + timedelta(hours=1))
    scattered = _hours(*range(0, 202, 2))
    intervals = post_ingest_intervals(scattered)
    assert len(intervals) == 9 and {end - start for start, end in intervals} == {timedelta(days=1)}
    assert all(any(start <= hour < end for start, end in intervals) for hour in scattered)


async def test_a_batch_queues_the_hours_of_its_lines_and_only_a_suricata_batch_does() -> None:
    batch = ImportedBatch(
        batch_id=UUID(int=7),
        status=IngestStatus.complete,
        source_label="sensor",
        dataset_id=None,
        counts=BatchCounts(received=3, duplicate=3),  # nothing new, and no rule may have run
        started_at=T,
        finished_at=T,
        hours=frozenset({datetime(2026, 9, 1, 10, tzinfo=UTC)}),
    )
    queued: list[tuple[datetime, datetime]] = []

    async def enqueue(start: datetime, end: datetime) -> str:
        queued.append((start, end))
        return "m"

    hour = (datetime(2026, 9, 1, 10, tzinfo=UTC), datetime(2026, 9, 1, 11, tzinfo=UTC))
    assert await sweep_batch(batch, enqueue) == queued == [hour]
    assert await sweep_batch(replace(batch, hours=frozenset()), enqueue) == []
    zeek = replace(batch, source_type=SourceType.zeek_conn)
    assert await sweep_batch(zeek, enqueue) == [] and queued == [hour]


def test_an_upload_that_keeps_failing_is_tried_ever_more_rarely() -> None:
    """Were one to bring the database down, a try every five minutes would keep it down. Were the
    wait to double for ever, a disk with room again would be noticed after days."""
    minute, tries, handed_over = timedelta(minutes=1), [], T
    for tick in range(0, 700, 5):
        if is_overdue(T, handed_over, T + tick * minute):
            handed_over = T + tick * minute
            tries.append(tick)
    assert tries == [5, 10, 20, 40, 80, *range(140, 700, 60)]
    # After an outage of two days it is its turn at the first look, not two days later.
    assert is_overdue(T, T + minute, T + timedelta(days=2))


def test_the_broker_carries_the_periodiq_middleware_with_the_configured_skip_delay() -> None:
    broker = broker_module.build_broker(make_settings(schedule_skip_delay_seconds=120))
    [middleware] = [m for m in broker.middleware if isinstance(m, PeriodiqMiddleware)]
    assert middleware.skip_delay == 120
    assert "periodic" in broker.actor_options


def test_the_periodic_actors_register_with_their_cron_lines(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``periodiq aegisnet.workers.main`` reads the ``periodic`` option of every declared
    actor; each must be on a queue that the worker consumes."""
    monkeypatch.setenv("SWEEP_CADENCE_MINUTES", "15")
    monkeypatch.setenv("BASELINE_RECOMPUTE_HOUR", "3")
    from aegisnet.config import get_settings

    get_settings.cache_clear()
    previous = dramatiq.get_broker()
    stub = StubBroker()
    stub.add_middleware(PeriodiqMiddleware())
    dramatiq.set_broker(stub)
    try:
        from aegisnet.workers import schedule

        if SCHEDULED_SWEEP_ACTOR not in stub.get_declared_actors():
            schedule = importlib.reload(schedule)  # re-run the decorators against the stub
        declared = stub.get_declared_actors()
        # All four. `nightly_retention` (Chunk 25, ADR-033) went unasserted here for eight
        # chunks, so the scheduler could have stopped sending it with the suite still green.
        assert {
            SCHEDULED_SWEEP_ACTOR,
            NIGHTLY_BASELINES_ACTOR,
            NIGHTLY_RETENTION_ACTOR,
            RESUME_UPLOADS_ACTOR,
        } <= declared
        resume = stub.get_actor(RESUME_UPLOADS_ACTOR)
        assert resume.queue_name == INGEST_QUEUE and resume.options["max_retries"] == 0
        assert str(resume.options["periodic"]) == "*/5 * * * *"
        sweep = stub.get_actor(SCHEDULED_SWEEP_ACTOR)
        nightly = stub.get_actor(NIGHTLY_BASELINES_ACTOR)
        retention = stub.get_actor(NIGHTLY_RETENTION_ACTOR)
        assert sweep.queue_name == nightly.queue_name == retention.queue_name == DETECTION_QUEUE
        assert schedule.SWEEP_CRON == "*/15 * * * *" and schedule.BASELINE_CRON == "0 3 * * *"
        assert schedule.RETENTION_CRON == "0 3 * * *"
        assert str(sweep.options["periodic"]) == "*/15 * * * *"
        assert str(nightly.options["periodic"]) == "0 3 * * *"
        assert str(retention.options["periodic"]) == "0 3 * * *"
        assert sweep.options["max_retries"] == 0 and nightly.options["max_retries"] == 0
        # The prune is the one job where a retry could delete twice as much as intended.
        assert retention.options["max_retries"] == 0
    finally:
        dramatiq.set_broker(previous)
        get_settings.cache_clear()


# The kernel hands the first program of a container no signal that it has no handler for.
FIRST_PROGRAM = """
import signal, periodiq
signal.signal(signal.SIGTERM, signal.SIG_IGN)
signal.signal(signal.SIGINT, signal.default_int_handler)
periodiq.entrypoint()
"""
QUIET = """
import dramatiq, periodiq
from dramatiq.brokers.stub import StubBroker
dramatiq.set_broker(StubBroker(middleware=[periodiq.PeriodiqMiddleware()]))
@dramatiq.actor(periodic=periodiq.cron("0 0 29 2 *"))
def once_in_four_years(): ...
"""


def test_the_scheduler_ends_when_docker_asks_it_to(tmp_path: Path) -> None:
    """It did not listen, so every stop and every update waited ten seconds and then killed it."""
    (tmp_path / "quiet.py").write_text(QUIET)
    manifest = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    asked = signal.Signals[manifest["services"]["scheduler"].get("stop_signal", "SIGTERM")]
    command = [sys.executable, "-c", FIRST_PROGRAM, "quiet"]
    with subprocess.Popen(  # noqa: S603 - this interpreter and the lines above, no shell
        command, cwd=tmp_path, stderr=subprocess.PIPE, text=True
    ) as scheduler:
        try:
            assert scheduler.stderr is not None
            assert any("once_in_four_years" in line for line in scheduler.stderr), "never started"
            scheduler.send_signal(asked)
            scheduler.wait(timeout=5)
        finally:
            scheduler.kill()
