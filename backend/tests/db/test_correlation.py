"""Correlation against PostgreSQL 16: what a case says about itself as it grows (ADR-023).

The unit suite runs correlation against fakes. These run it against the real stores, because
the defect they were written for lived in the gap between the two: linking an alert marks it
``correlated``, so the next run no longer sees it, and a case extended in a second run was
described by its newest alerts alone.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from aegisnet.adapters.db import detection_store
from aegisnet.adapters.db.detection_store import SqlAlertStore, SqlRuleStore
from aegisnet.adapters.db.incident_store import SqlIncidentStore
from aegisnet.adapters.db.ingest_store import SqlIngestStore
from aegisnet.adapters.db.session import make_session_factory
from aegisnet.domain.correlation import MAX_INCIDENT_SPAN
from aegisnet.domain.enums import (
    EntityType,
    IncidentStatus,
    IngestMethod,
    SampleRole,
    SourceType,
    TimelineEntryType,
)
from aegisnet.domain.ports import (
    AlertFilter,
    AlertRecord,
    BatchProvenance,
    IncidentFilter,
    IncidentRecord,
    NewAlert,
    NewTimelineEntry,
)
from aegisnet.services.correlation_service import CorrelationService
from aegisnet.services.incident_service import IncidentService, StatusChange, StatusRefusedError
from aegisnet.services.ingest_service import IngestService, limits_from_settings
from aegisnet.workers import actors
from tests.conftest import make_settings
from tests.db.conftest import somebody_waits

pytestmark = [pytest.mark.db, pytest.mark.integration]

T0 = datetime(2026, 9, 6, 10, 0, tzinfo=UTC)
NOW = datetime(2026, 9, 6, 16, 0, tzinfo=UTC)
HOST = "10.10.0.42"
RULES = ("D-001", "D-002", "D-004", "D-005")


@pytest.fixture(autouse=True)
async def clean_tables(migrator_engine: AsyncEngine) -> AsyncIterator[None]:
    async with migrator_engine.begin() as connection:
        for table in ("incident_timeline", "incident_alerts", "incidents", "alerts"):
            await connection.execute(text(f"DELETE FROM {table}"))  # noqa: S608 - fixed names
        for table in ("events", "ingest_batches"):
            await connection.execute(text(f"DELETE FROM {table}"))  # noqa: S608 - fixed names
    yield


@pytest.fixture
async def sessions(app_engine: AsyncEngine):  # type: ignore[no-untyped-def]
    factory = make_session_factory(app_engine)
    for rule in RULES:
        await SqlRuleStore(factory).upsert(
            rule_id=rule,
            name=rule,
            version=1,
            base_severity=3,
            window_seconds=3600,
            params={},
            description="test rule",
            mitre_hint=None,
            now=NOW,
        )
    return factory


def _alert(rule: str, minute: int, severity: int = 3, *, lasts: int = 1) -> NewAlert:
    at = T0 + timedelta(minutes=minute)
    return NewAlert(
        rule_id=rule,
        rule_version=1,
        dedup_key=f"{rule}:src_ip={HOST}:{at.isoformat()}",
        severity=severity,
        confidence=0.8,
        severity_rationale={"result": severity},
        entity_type=EntityType.src_ip,
        entity_value=HOST,
        first_seen=at,
        last_seen=at + timedelta(minutes=lasts),
        evidence={},
        event_count=3,
        samples=(),
        assets=(),
    )


async def test_a_case_that_grows_in_a_later_run_keeps_everything_it_already_knew(
    sessions,
) -> None:  # type: ignore[no-untyped-def]
    """Three rules escalated this case. A fourth alert arriving an hour later must not turn it
    into a single-rule case of ordinary severity: severity is the worst of *all* its members,
    and the escalation counts all of its rules (PRD FR-6.2)."""
    alerts, incidents = SqlAlertStore(sessions), SqlIncidentStore(sessions)
    correlation = CorrelationService(incidents, alerts, clock=lambda: NOW)
    await alerts.create_many(
        [_alert("D-001", 0), _alert("D-002", 5), _alert("D-005", 20, severity=4)], NOW
    )
    await correlation.correlate(T0, T0 + timedelta(hours=1))
    [case] = (await incidents.list(IncidentFilter(limit=10))).items
    assert (case.severity, case.distinct_rule_count) == (5, 3)

    await alerts.create_many([_alert("D-004", 60)], NOW)
    outcome = await correlation.correlate(T0, T0 + timedelta(hours=2))

    assert (outcome.cases_opened, outcome.cases_extended) == (0, 1)
    [grown] = (await incidents.list(IncidentFilter(limit=10))).items
    assert grown.distinct_rule_count == 4
    assert grown.severity == 5
    assert grown.severity_rationale["escalated"] is True
    assert grown.title == f"Port scan, failed logins, beaconing and unusual upload from {HOST}"


async def test_runs_that_start_together_take_turns_and_open_one_case(sessions) -> None:  # type: ignore[no-untyped-def]
    """A scheduled sweep and a post-ingest sweep may finish at the same moment. Each run asks
    whether the host has an open case; asked together, both would hear no."""
    alerts = SqlAlertStore(sessions)
    await alerts.create_many([_alert("D-001", 0), _alert("D-002", 5)], NOW)
    runs = [CorrelationService(SqlIncidentStore(sessions), alerts) for _ in range(4)]

    outcomes = await asyncio.gather(*(r.correlate(T0, T0 + timedelta(hours=1)) for r in runs))

    assert sum(outcome.cases_opened for outcome in outcomes) == 1
    [case] = (await SqlIncidentStore(sessions).list(IncidentFilter(limit=10))).items
    detail = await SqlIncidentStore(sessions).get(case.id)
    assert detail is not None and len(detail.alert_ids) == 2


async def test_a_sweep_in_the_worker_files_what_it_raised(
    sessions, db_settings, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(actors, "get_settings", lambda: db_settings)
    await SqlAlertStore(sessions).create_many([_alert("D-001", 0)], NOW)

    await actors.run_sweep(T0, T0 + timedelta(hours=1))

    [case] = (await SqlIncidentStore(sessions).list(IncidentFilter(limit=10))).items
    assert case.title == f"Port scan from {HOST}"


async def test_an_alert_that_a_stopped_worker_left_behind_gets_its_case(
    sessions, db_settings, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    """The power failed after the sweep and before its alerts were filed. D-006 has one alert a day
    for a machine, and it began in an hour that no later sweep looks at. So it grew until midnight
    and nobody was told of it (ADR-051)."""
    monkeypatch.setattr(actors, "get_settings", lambda: db_settings)
    await SqlAlertStore(sessions).create_many([_alert("D-001", 6)], NOW)

    await actors.run_sweep(T0 + timedelta(hours=30), T0 + timedelta(hours=31))

    [case] = (await SqlIncidentStore(sessions).list(IncidentFilter(limit=10))).items
    assert case.title == f"Port scan from {HOST}"


# ---------------------------------------------------------------- an alert that goes on (ADR-039)


async def _stored(sessions) -> list[AlertRecord]:  # type: ignore[no-untyped-def]
    page = await SqlAlertStore(sessions).list(AlertFilter(limit=50))
    return sorted(page.items, key=lambda alert: (alert.created_at, alert.first_seen))


async def _cases(sessions) -> list[IncidentRecord]:  # type: ignore[no-untyped-def]
    page = await SqlIncidentStore(sessions).list(IncidentFilter(limit=50))
    return sorted(page.items, key=lambda case: case.case_number)


async def _close(sessions, case: IncidentRecord, status: IncidentStatus, at: datetime) -> None:  # type: ignore[no-untyped-def]
    closed = await SqlIncidentStore(sessions).set_status(
        case.id,
        expected=case.status,
        target=status,
        closure_reason=None,
        entry=NewTimelineEntry(
            occurred_at=at, entry_type=TimelineEntryType.status_change, summary="closed"
        ),
        now=at,
    )
    assert closed is not None


async def test_an_alert_seen_again_moves_on_without_becoming_a_second_one(sessions) -> None:  # type: ignore[no-untyped-def]
    alerts = SqlAlertStore(sessions)
    assert await alerts.create_many([_alert("D-004", 0, lasts=50)], NOW) == 1
    [first] = await _stored(sessions)

    again = replace(_alert("D-004", 0, lasts=290), evidence={"connections": 999}, severity=5)
    assert await alerts.create_many([again], NOW + timedelta(hours=1)) == 0
    # A sweep over an older interval arrives late and must not pull the alert backwards.
    assert await alerts.create_many([_alert("D-004", 0, lasts=10)], NOW) == 0

    [stored] = await _stored(sessions)
    assert stored.last_seen == again.last_seen
    assert replace(stored, last_seen=first.last_seen) == first, "nothing else about it changed"


def _grown(count: int, severity: int) -> NewAlert:
    return replace(
        _alert("D-001", 0, severity),
        event_count=count,
        evidence={"flows": count},
        severity_rationale={"result": severity, "count": count},
    )


async def test_an_alert_takes_over_what_a_later_sweep_measured_and_never_shrinks(sessions) -> None:  # type: ignore[no-untyped-def]
    """Swept every minute, a scan is met at its first twenty ports (ADR-044). Several sweeps may
    see it at the same moment, each as far as it had come, and may finish in any order."""
    alerts = SqlAlertStore(sessions)
    assert await alerts.create_many([_grown(20, 3)], NOW) == 1
    [met] = await _stored(sessions)

    finds = [_grown(count, 3 if count < 60 else 4) for count in (45, 900, 30, 60, 500)]
    assert await asyncio.gather(*(alerts.create_many([find], NOW) for find in finds)) == [0] * 5

    [stored] = await _stored(sessions)
    assert (stored.event_count, stored.severity, stored.evidence) == (900, 4, {"flows": 900})
    assert stored.severity_rationale == {"result": 4, "count": 900}
    assert (stored.id, stored.first_seen, stored.created_at) == (
        met.id,
        met.first_seen,
        met.created_at,
    )

    # More events that amount to less are not the better description.
    assert await alerts.create_many([_grown(901, 3)], NOW) == 0
    assert await _stored(sessions) == [stored]


async def test_an_open_case_is_as_severe_as_its_alert_has_become(sessions) -> None:  # type: ignore[no-untyped-def]
    alerts, incidents = SqlAlertStore(sessions), SqlIncidentStore(sessions)
    correlation = CorrelationService(incidents, alerts, clock=lambda: NOW)
    await alerts.create_many([_grown(20, 3)], NOW)
    await correlation.correlate(T0, T0 + timedelta(hours=1))

    await alerts.create_many([_grown(900, 4)], NOW)
    assert await incidents.follow_alerts(NOW) == 1
    assert await incidents.follow_alerts(NOW) == 0, "nothing grew since, so nothing is written"

    [case] = await _cases(sessions)
    assert (case.severity, case.severity_rationale["member_max"]) == (4, 4)
    detail = await incidents.get(case.id)
    assert detail is not None
    assert [(entry.entry_type, entry.alert_id is None) for entry in detail.timeline] == [
        (TimelineEntryType.alert_fired, False),
        (TimelineEntryType.observation, True),
    ]

    # Judged as it was: neither the alert nor its case moves after the closure.
    await _close(sessions, case, IncidentStatus.closed_benign, NOW)
    before = (await _stored(sessions), await _cases(sessions))
    await alerts.create_many([_grown(5000, 5)], NOW)
    assert await incidents.follow_alerts(NOW) == 0
    assert (await _stored(sessions), await _cases(sessions)) == before


@pytest.mark.parametrize("rules", [("D-001", "D-005"), ("D-005", "D-001")])
async def test_a_sweep_and_a_correlation_that_need_the_same_alerts_take_turns(
    sessions, app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch, rules: tuple[str, str]
) -> None:  # type: ignore[no-untyped-def]
    """A sweep has them in the order that its rule found them in, and a correlation in the order
    in which they were first seen. PostgreSQL cancels one of the two when each of them holds an
    alert that the other one is waiting for."""
    alerts, incidents = SqlAlertStore(sessions), SqlIncidentStore(sessions)
    correlation = CorrelationService(incidents, alerts, clock=lambda: NOW)
    found = {"D-001": _alert("D-001", 9), "D-005": _alert("D-005", 1)}
    for rule in ("D-005", "D-001"):  # stored in neither of the two orders
        await alerts.create_many([found[rule]], NOW)
    seen_again, linking = detection_store._seen_again, []

    async def then_the_correlation_begins(*stored):  # type: ignore[no-untyped-def]
        told = await seen_again(*stored)
        if not linking:
            linking.append(asyncio.create_task(correlation.correlate(T0, T0 + timedelta(hours=1))))
            await somebody_waits(app_engine)
        return told

    monkeypatch.setattr(detection_store, "_seen_again", then_the_correlation_begins)
    grown = [replace(found[rule], event_count=50) for rule in rules]
    assert await alerts.create_many(grown, NOW) == 0
    await linking[0]
    [case] = await _cases(sessions)
    assert case.distinct_rule_count == 2
    assert {alert.event_count for alert in await _stored(sessions)} == {50}


async def test_a_sweep_waits_for_a_case_that_is_being_closed(
    sessions, app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:  # type: ignore[no-untyped-def]
    """The case was open when the sweep came to its alert, and is closed by the time that it is
    the sweep's turn."""
    alerts, incidents = SqlAlertStore(sessions), SqlIncidentStore(sessions)
    correlation = CorrelationService(incidents, alerts, clock=lambda: NOW)
    await alerts.create_many([_grown(20, 3)], NOW)
    await correlation.correlate(T0, T0 + timedelta(hours=1))
    [case], [judged] = await _cases(sessions), await _stored(sessions)
    append_one, sweeps = SqlIncidentStore._append_one, []

    async def while_a_sweep_begins(self, *args, **options) -> None:  # type: ignore[no-untyped-def]
        await append_one(self, *args, **options)
        later = replace(_grown(900, 4), last_seen=T0 + timedelta(minutes=9))
        sweeps.append(asyncio.create_task(alerts.create_many([later], NOW)))
        await somebody_waits(app_engine)

    monkeypatch.setattr(SqlIncidentStore, "_append_one", while_a_sweep_begins)
    await _close(sessions, case, IncidentStatus.closed_benign, NOW)
    assert await sweeps[0] == 0
    assert await _stored(sessions) == [judged]


async def test_a_case_that_is_closed_while_a_sweep_writes_is_judged_with_what_it_wrote(
    sessions, app_engine: AsyncEngine
) -> None:  # type: ignore[no-untyped-def]
    """No correlation comes back to a closed case, so it has to be as severe as its alert when
    it is closed. The timeline says so before it says that somebody closed it."""
    alerts, incidents = SqlAlertStore(sessions), SqlIncidentStore(sessions)
    correlation = CorrelationService(incidents, alerts, clock=lambda: NOW)
    await alerts.create_many([_grown(20, 3)], NOW)
    await correlation.correlate(T0, T0 + timedelta(hours=1))
    [case] = await _cases(sessions)

    async with sessions() as sweep, sweep.begin():
        later = {"later": T0 + timedelta(minutes=9)}
        await sweep.execute(text("UPDATE alerts SET severity = 4, last_seen = :later"), later)
        closing = asyncio.create_task(
            _close(sessions, case, IncidentStatus.closed_true_positive, NOW)
        )
        await somebody_waits(app_engine)
    await closing
    detail = await incidents.get(case.id)
    assert detail is not None and detail.incident.window_end == later["later"]
    assert (detail.incident.severity, detail.alerts[0].severity) == (4, 4)
    assert [line.entry_type for line in detail.timeline] == [
        TimelineEntryType.alert_fired,
        TimelineEntryType.observation,
        TimelineEntryType.status_change,
    ]


async def test_a_case_that_became_worse_is_not_closed_by_whoever_read_it_before(
    sessions,
) -> None:  # type: ignore[no-untyped-def]
    """An alert that goes on is no news. One that has become more severe is."""
    alerts, incidents = SqlAlertStore(sessions), SqlIncidentStore(sessions)
    cases = IncidentService(incidents, clock=lambda: NOW)
    await alerts.create_many([_grown(20, 3)], NOW)
    await CorrelationService(incidents, alerts, clock=lambda: NOW).correlate(
        T0, T0 + timedelta(hours=1)
    )
    [case] = await _cases(sessions)
    read = await cases.get(case.id)

    async def close(seen: int) -> StatusChange:
        return await cases.change_status(case.id, IncidentStatus.closed_benign, revision=seen)

    await alerts.create_many([_grown(30, 3)], NOW)
    assert (await cases.get(case.id)).revision == read.revision
    await alerts.create_many([_grown(900, 4)], NOW)
    with pytest.raises(StatusRefusedError, match="look at it again"):
        await close(read.revision)
    assert (await _cases(sessions))[0].status is IncidentStatus.new

    await close((await cases.get(case.id)).revision)
    assert (await _cases(sessions))[0].status is IncidentStatus.closed_benign


async def test_a_note_that_is_written_while_its_case_is_being_closed_is_kept(
    sessions, app_engine: AsyncEngine
) -> None:  # type: ignore[no-untyped-def]
    """The closure waits for a sweep, and the note for the closure. What the sweep wrote makes the
    case more severe, and a closure that locked it for that more strongly than before would then
    wait for the note."""
    alerts, incidents = SqlAlertStore(sessions), SqlIncidentStore(sessions)
    correlation = CorrelationService(incidents, alerts, clock=lambda: NOW)
    await alerts.create_many([_grown(20, 3)], NOW)
    await correlation.correlate(T0, T0 + timedelta(hours=1))
    [case] = await _cases(sessions)
    noted = NewTimelineEntry(
        occurred_at=NOW, entry_type=TimelineEntryType.note_added, summary="noted"
    )

    async with sessions() as sweep, sweep.begin():
        await sweep.execute(text("UPDATE alerts SET severity = 4"))
        closing = asyncio.create_task(
            _close(sessions, case, IncidentStatus.closed_true_positive, NOW)
        )
        await somebody_waits(app_engine)
        writing = asyncio.create_task(
            incidents.add_note(
                case.id, body="Called the owner.", author_id=None, entry=noted, now=NOW
            )
        )
        await somebody_waits(app_engine, how_many=2)
    await asyncio.gather(closing, writing)
    [closed] = await _cases(sessions)
    assert (closed.status, closed.severity) == (IncidentStatus.closed_true_positive, 4)
    notes = await incidents.list_notes(case.id, limit=10, cursor=None)
    assert [note.body for note in notes.items] == ["Called the owner."]


async def test_an_alert_whose_case_is_closed_before_it_gets_there_opens_another(
    sessions, app_engine: AsyncEngine
) -> None:  # type: ignore[no-untyped-def]
    """The correlation read the case as open, and waits while an analyst closes it. Without a case
    nobody would see the alert until a correlation of the same hours came by again."""
    alerts, incidents = SqlAlertStore(sessions), SqlIncidentStore(sessions)
    correlation = CorrelationService(incidents, alerts, clock=lambda: NOW)
    hour = (T0, T0 + timedelta(hours=1))
    await alerts.create_many([_alert("D-001", 0)], NOW)
    await correlation.correlate(*hour)
    await alerts.create_many([_alert("D-002", 5)], NOW)

    async with sessions() as analyst, analyst.begin():
        await analyst.execute(
            text("UPDATE incidents SET status = 'closed_benign', closed_at = :now"), {"now": NOW}
        )
        filing = asyncio.create_task(correlation.correlate(*hour))
        await somebody_waits(app_engine)
    outcome = await filing
    assert (outcome.cases_opened, outcome.cases_extended, outcome.alerts_correlated) == (1, 0, 1)
    closed, opened = await _cases(sessions)
    assert (closed.status, closed.title) == (IncidentStatus.closed_benign, f"Port scan from {HOST}")
    assert (opened.status, opened.title) == (IncidentStatus.new, f"Failed logins from {HOST}")


async def test_a_case_that_is_closed_while_it_waits_to_be_described_again_stays_as_it_was_judged(
    sessions, app_engine: AsyncEngine
) -> None:  # type: ignore[no-untyped-def]
    alerts, incidents = SqlAlertStore(sessions), SqlIncidentStore(sessions)
    correlation = CorrelationService(incidents, alerts, clock=lambda: NOW)
    await alerts.create_many([_grown(20, 3)], NOW)
    await correlation.correlate(T0, T0 + timedelta(hours=1))
    await alerts.create_many([_grown(900, 4)], NOW)

    async with sessions() as analyst, analyst.begin():
        await analyst.execute(
            text("UPDATE incidents SET status = 'closed_benign', closed_at = :now"), {"now": NOW}
        )
        waiting = asyncio.create_task(incidents.follow_alerts(NOW))
        await somebody_waits(app_engine)
    assert await waiting == 0
    [case] = await _cases(sessions)
    assert (case.status, case.severity) == (IncidentStatus.closed_benign, 3)
    detail = await incidents.get(case.id)
    assert detail is not None and len(detail.timeline) == 1


async def test_the_open_case_follows_its_alert_and_takes_what_happens_next(sessions) -> None:  # type: ignore[no-untyped-def]
    alerts = SqlAlertStore(sessions)
    correlation = CorrelationService(SqlIncidentStore(sessions), alerts, clock=lambda: NOW)
    day = (T0, T0 + timedelta(hours=14))
    await alerts.create_many([_alert("D-004", 0, lasts=50)], NOW)
    await correlation.correlate(*day)

    await alerts.create_many([_alert("D-004", 0, lasts=290), _alert("D-001", 300)], NOW)
    outcome = await correlation.correlate(*day)

    assert (outcome.cases_opened, outcome.cases_extended) == (0, 1)
    [case] = await _cases(sessions)
    assert case.window_end == T0 + timedelta(minutes=301)
    assert case.title == f"Port scan and beaconing from {HOST}"


async def test_a_case_follows_its_alert_only_as_far_as_a_case_may_reach(sessions) -> None:  # type: ignore[no-untyped-def]
    alerts, incidents = SqlAlertStore(sessions), SqlIncidentStore(sessions)
    correlation = CorrelationService(incidents, alerts, clock=lambda: NOW)
    await alerts.create_many([_alert("D-004", 0, lasts=50)], NOW)
    await correlation.correlate(T0, T0 + timedelta(hours=2))
    assert await incidents.follow_alerts(NOW) == 0, "nothing moved, so nothing is written"

    await alerts.create_many([_alert("D-004", 0, lasts=60 * 30)], NOW)
    assert await incidents.follow_alerts(NOW) == 1
    [case] = await _cases(sessions)
    assert case.window_end - case.window_start == MAX_INCIDENT_SPAN


@pytest.mark.parametrize(
    "status", [IncidentStatus.closed_false_positive, IncidentStatus.closed_benign]
)
async def test_what_an_analyst_judged_harmless_stays_quiet(sessions, status) -> None:  # type: ignore[no-untyped-def]
    alerts = SqlAlertStore(sessions)
    correlation = CorrelationService(SqlIncidentStore(sessions), alerts, clock=lambda: NOW)
    await alerts.create_many([_alert("D-004", 0, lasts=50)], NOW)
    await correlation.correlate(T0, T0 + timedelta(hours=2))
    [case] = await _cases(sessions)
    [before] = await _stored(sessions)
    await _close(sessions, case, status, T0 + timedelta(hours=1))

    assert await alerts.create_many([_alert("D-004", 0, lasts=600)], NOW) == 0

    assert await _stored(sessions) == [before], "a closed case's evidence is left as it was judged"


async def test_a_confirmed_beacon_that_goes_on_after_its_case_closed_is_told_again(
    sessions,
) -> None:  # type: ignore[no-untyped-def]
    """Somebody confirmed the threat, dealt with the machine and closed the case. If the beacon
    is still there an hour later the containment failed, and waiting for the next day's alert
    to say so would be the worst moment to be quiet."""
    alerts = SqlAlertStore(sessions)
    correlation = CorrelationService(SqlIncidentStore(sessions), alerts, clock=lambda: NOW)
    day = (T0, T0 + timedelta(hours=14))
    await alerts.create_many([_alert("D-004", 0, lasts=50)], NOW)
    await correlation.correlate(*day)
    [first] = await _cases(sessions)
    confirmed = IncidentStatus.closed_true_positive
    await _close(sessions, first, confirmed, T0 + timedelta(minutes=60))

    # A re-sweep of what happened before the closure says nothing new.
    assert await alerts.create_many([_alert("D-004", 0, lasts=55)], NOW) == 0
    going_on = replace(_alert("D-004", 0, lasts=110), first_seen=T0 + timedelta(minutes=61))
    assert await alerts.create_many([going_on], NOW) == 1
    assert await alerts.create_many([going_on], NOW) == 0, "told once, not once per sweep"
    await correlation.correlate(*day)

    first, second = await _cases(sessions)
    assert first.status is confirmed and second.status is IncidentStatus.new
    detail = await SqlIncidentStore(sessions).get(second.id)
    assert detail is not None
    assert any(first.case_number in entry.summary for entry in detail.timeline)

    # And if that one is closed as confirmed as well, the next contact is told again.
    await _close(sessions, second, confirmed, T0 + timedelta(minutes=120))
    still_there = replace(going_on, last_seen=T0 + timedelta(hours=3))
    assert await alerts.create_many([still_there], NOW) == 1
    keys = [alert.dedup_key for alert in await _stored(sessions)]
    assert len(set(keys)) == 3 and sum(key.count(":after=") for key in keys) == 3


# ---------------------------------------------------------------- whose network a case is about


async def _event(sessions, line: dict[str, object], *, dataset: str | None = None) -> UUID:  # type: ignore[no-untyped-def]
    """The id of this record once it is imported, from a registered dataset or from a sensor."""
    method = IngestMethod.registry_import if dataset else IngestMethod.api_ndjson
    provenance = BatchProvenance(SourceType.suricata_eve, "test", method, dataset_id=dataset)
    ingest = IngestService(SqlIngestStore(sessions), limits_from_settings(make_settings()))
    summary = await ingest.ingest([json.dumps(line)], provenance)
    assert summary.counts.stored == 1
    async with sessions() as session:
        which = text("SELECT id FROM events WHERE batch_id = :batch")
        event_id: UUID = (await session.execute(which, {"batch": summary.batch_id})).scalar_one()
        return event_id


def _connection(port: int, to: str = "203.0.113.55") -> dict[str, object]:
    at = T0.isoformat()
    ends = {"src_ip": HOST, "src_port": port, "dest_ip": to, "dest_port": 443, "proto": "TCP"}
    return {"timestamp": at, "event_type": "flow", "flow": {"start": at}} | ends


async def test_a_case_is_a_demonstration_only_if_all_its_evidence_is(sessions) -> None:  # type: ignore[no-untyped-def]
    """The sample brief may stand on such a case, and on no other (ADR-031)."""
    alerts, incidents = SqlAlertStore(sessions), SqlIncidentStore(sessions)
    correlation = CorrelationService(incidents, alerts, clock=lambda: NOW)
    sample = await _event(sessions, _connection(50_001), dataset="aegisnet-demo")
    real = await _event(sessions, _connection(50_002))
    role = SampleRole.first
    await alerts.create_many([replace(_alert("D-004", 0), samples=((sample, role),))], NOW)
    await correlation.correlate(T0, T0 + timedelta(hours=1))
    [case] = await _cases(sessions)
    assert await incidents.is_from_datasets(case.id) is True

    await alerts.create_many([replace(_alert("D-001", 5), samples=((real, role),))], NOW)
    await correlation.correlate(T0, T0 + timedelta(hours=1))
    [grown] = await _cases(sessions)
    assert grown.id == case.id and grown.distinct_rule_count == 2
    assert await incidents.is_from_datasets(case.id) is False


async def test_a_case_without_an_event_on_record_is_nobodys_demonstration(sessions) -> None:  # type: ignore[no-untyped-def]
    alerts, incidents = SqlAlertStore(sessions), SqlIncidentStore(sessions)
    await alerts.create_many([_alert("D-004", 0)], NOW)
    await CorrelationService(incidents, alerts, clock=lambda: NOW).correlate(
        T0, T0 + timedelta(hours=1)
    )
    [case] = await _cases(sessions)
    assert await incidents.is_from_datasets(case.id) is False


# ---------------------------------------------------------------- what a signature's number means


def _matched(minute: int, signature_id: int) -> dict[str, object]:
    at = (T0 + timedelta(minutes=minute)).isoformat()
    ends = {"src_ip": HOST, "src_port": 49_000, "dest_ip": "203.0.113.55", "proto": "TCP"}
    alert = {"signature_id": signature_id, "signature": f"ET MALWARE {signature_id}", "severity": 1}
    return {"timestamp": at, "event_type": "alert", "alert": alert} | ends


async def test_an_alert_seen_again_brings_a_match_of_each_signature_that_is_new_to_it(
    sessions,
) -> None:  # type: ignore[no-untyped-def]
    """Its evidence has only their numbers, and the page of the alert gets their names from its
    samples (ADR-046)."""
    alerts = SqlAlertStore(sessions)
    old = [await _event(sessions, _matched(minute, 2022952)) for minute in (0, 1, 2)]
    new = [await _event(sessions, _matched(minute, 2024216)) for minute in (5, 4)]
    signed = _alert("D-002", 0)
    first = replace(
        signed, evidence={"signature_ids": [2022952]}, samples=((old[0], SampleRole.first),)
    )
    assert await alerts.create_many([first], NOW) == 1
    [stored] = await _stored(sessions)

    async def samples() -> dict[UUID, SampleRole]:
        detail = await alerts.get(stored.id)
        assert detail is not None
        return dict(detail.events)

    every = tuple((event_id, SampleRole.sample) for event_id in (*old, *new))
    both = {"signature_ids": [2022952, 2024216]}
    again = replace(signed, evidence=both, samples=every, event_count=5)
    for _ in range(2):
        assert await alerts.create_many([again], NOW) == 0
        expected = {old[0]: SampleRole.first, new[1]: SampleRole.sample}
        assert await samples() == expected, "the first match of the new one, and it alone"

    correlation = CorrelationService(SqlIncidentStore(sessions), alerts, clock=lambda: NOW)
    await correlation.correlate(T0, T0 + timedelta(hours=1))
    [case] = await _cases(sessions)
    await _close(sessions, case, IncidentStatus.closed_benign, T0 + timedelta(hours=1))
    assert await alerts.create_many([replace(again, event_count=6)], NOW) == 0
    assert await samples() == expected, "what was judged stays as it was judged"


@pytest.mark.parametrize(
    "status", [IncidentStatus.closed_false_positive, IncidentStatus.closed_benign]
)
async def test_whoever_closes_a_case_has_judged_the_signatures_that_had_matched_and_no_other(
    sessions, status: IncidentStatus
) -> None:  # type: ignore[no-untyped-def]
    """Somebody tries D-006 with the name from the guide and closes the case as benign. A trojan
    on the same machine an hour later is no part of what was judged (ADR-046)."""
    alerts, incidents = SqlAlertStore(sessions), SqlIncidentStore(sessions)
    correlation = CorrelationService(incidents, alerts, clock=lambda: NOW)
    numbers = (9200008, 2024216, *range(2_100_000, 2_100_011))
    matches = {n: await _event(sessions, _matched(m, n)) for m, n in enumerate(numbers)}

    async def found(*signatures: int) -> int:
        """How many alerts a sweep raises that finds these, as D-006 writes them down."""
        return await alerts.create_many(
            [
                replace(
                    _alert("D-002", 0),
                    evidence={"signature_ids": sorted(signatures)[:10]},
                    samples=tuple((matches[n], SampleRole.sample) for n in signatures),
                    event_count=len(signatures),
                )
            ],
            NOW,
        )

    async def close_the_open_case() -> IncidentRecord:
        await correlation.correlate(T0, T0 + timedelta(hours=1))
        *_, case = await _cases(sessions)
        await _close(sessions, case, status, NOW)
        return case

    trial, trojan, *others = numbers
    assert await found(trial) == 1
    first = await close_the_open_case()
    assert await found(trial) == 0, "judged"
    assert await found(trial, trojan) == 1
    assert await found(trojan) == await found(trial, trojan) == 0, "told once"
    second = await close_the_open_case()
    assert second.id != first.id
    assert await found(trial, trojan) == await found(trojan) == await found(trial) == 0

    # Whatever part of them the next hours hold, and in whatever order.
    assert await found(*others[:2]) == 1
    await close_the_open_case()
    for some in ((trial, trojan), (trojan, others[0]), (others[1], trial), (trojan,)):
        assert await found(*some) == 0, "each of them was judged in one of the three cases"
    # Evidence has room for the numbers of ten. The samples know the others.
    assert await found(*others[:10], trojan) == 1
    await close_the_open_case()
    assert await found(*others[:10], trojan) == 0
    assert await found(*others, trojan) == 1
    keys = [alert.dedup_key for alert in await _stored(sessions)]
    assert sorted(key.count(":after=") for key in keys) == [0, 1, 2, 3, 4]


async def test_a_trojan_that_joins_the_alert_behind_the_page_is_not_judged_with_it(
    sessions,
) -> None:  # type: ignore[no-untyped-def]
    """It is the same alert, and so the same number of them. Closing the case would have kept the
    trojan quiet until midnight (ADR-046)."""
    alerts, incidents = SqlAlertStore(sessions), SqlIncidentStore(sessions)
    cases = IncidentService(incidents, clock=lambda: NOW)
    trial, trojan = [
        await _event(sessions, _matched(m, n)) for m, n in enumerate((9200008, 2024216))
    ]

    async def found(*matches: UUID) -> int:
        numbers = {trial: 9200008, trojan: 2024216}
        evidence = {"signature_ids": sorted(numbers[match] for match in matches)}
        samples = tuple((match, SampleRole.sample) for match in matches)
        seen = replace(_alert("D-002", 0), evidence=evidence, samples=samples)
        return await alerts.create_many([replace(seen, event_count=len(matches))], NOW)

    assert await found(trial) == 1
    await CorrelationService(incidents, alerts).correlate(T0, T0 + timedelta(hours=1))
    [case] = await _cases(sessions)
    page = await cases.get(case.id)
    assert await found(trial, trojan) == 0, "the alert that is there grows"

    with pytest.raises(StatusRefusedError, match="look at it again"):
        await cases.change_status(case.id, IncidentStatus.closed_benign, revision=page.revision)

    now = await cases.get(case.id)
    assert now.revision == page.revision + 1
    await cases.change_status(case.id, IncidentStatus.closed_benign, revision=now.revision)
    assert await found(trial, trojan) == 0


async def test_what_was_judged_stays_judged_when_its_records_are_gone(
    sessions, migrator_engine: AsyncEngine
) -> None:  # type: ignore[no-untyped-def]
    """Retention deletes old records and keeps the alerts. Somebody may send the same day again."""
    alerts = SqlAlertStore(sessions)
    correlation = CorrelationService(SqlIncidentStore(sessions), alerts, clock=lambda: NOW)

    async def sent() -> int:
        match = await _event(sessions, _matched(0, 2024216))
        evidence, samples = {"signature_ids": [2024216]}, ((match, SampleRole.first),)
        found = replace(_alert("D-002", 0), evidence=evidence, samples=samples)
        return await alerts.create_many([found], NOW)

    assert await sent() == 1
    await correlation.correlate(T0, T0 + timedelta(hours=1))
    [case] = await _cases(sessions)
    await _close(sessions, case, IncidentStatus.closed_benign, NOW)
    async with migrator_engine.begin() as connection:
        await connection.execute(text("DELETE FROM events"))
    assert await sent() == 0


async def test_an_alert_never_has_more_samples_than_an_alert_may_have(
    sessions, monkeypatch: pytest.MonkeyPatch
) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(detection_store, "MAX_SAMPLES", 3)
    alerts = SqlAlertStore(sessions)
    ids = [await _event(sessions, _matched(minute, 2_000_000 + minute)) for minute in range(5)]
    evidence = {"signature_ids": [2_000_000 + minute for minute in range(5)]}
    for at in (ids[:1], ids):
        samples = tuple((event_id, SampleRole.sample) for event_id in at)
        found = replace(_alert("D-002", 0), evidence=evidence, samples=samples)
        await alerts.create_many([found], NOW)
    [stored] = await _stored(sessions)
    detail = await alerts.get(stored.id)
    assert detail is not None
    assert [event_id for event_id, _ in detail.events] == sorted(ids[:3])
