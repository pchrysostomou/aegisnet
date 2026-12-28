"""Correlation against fakes: what happens to a case when alerts keep arriving (ADR-023).

Three properties are what these tests are for, because they are what a reviewer would
disbelieve: a re-run adds nothing, a closed case is never quietly extended, and an alert that
is already in a case is left where it is.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest

from aegisnet.domain.correlation import MAX_INCIDENT_SPAN
from aegisnet.domain.enums import (
    AlertStatus,
    EntityType,
    IncidentStatus,
    TimelineEntryType,
)
from aegisnet.domain.incidents import Window
from aegisnet.domain.ports import AlertRecord, NewIncident
from aegisnet.services import correlation_service
from aegisnet.services.correlation_service import (
    CorrelationRunError,
    CorrelationService,
    summarise,
)
from tests.fakes import FakeAlertStore, FakeIncidentStore

pytestmark = pytest.mark.unit

T0 = datetime(2026, 9, 6, 10, 0, tzinfo=UTC)
NOW = datetime(2026, 9, 6, 12, 0, tzinfo=UTC)
WINDOW = (T0 - timedelta(hours=1), T0 + timedelta(days=1))
HOST = "10.10.0.42"


def stored_alert(
    rule: str,
    *,
    at: datetime,
    severity: int = 3,
    entity: str = HOST,
    entity_type: EntityType = EntityType.src_ip,
    status: AlertStatus = AlertStatus.open,
) -> AlertRecord:
    return AlertRecord(
        id=uuid4(),
        rule_id=rule,
        rule_version=1,
        dedup_key=f"{rule}:{entity_type.value}={entity}:{at.isoformat()}",
        severity=severity,
        confidence=0.8,
        severity_rationale={"result": severity},
        entity_type=entity_type,
        entity_value=entity,
        first_seen=at,
        last_seen=at + timedelta(seconds=30),
        evidence={},
        event_count=3,
        status=status,
        created_at=at,
    )


def service(
    alerts: list[AlertRecord], incidents: FakeIncidentStore | None = None
) -> tuple[CorrelationService, FakeIncidentStore, FakeAlertStore]:
    alert_store = FakeAlertStore()
    for alert in alerts:
        alert_store.rows[alert.id] = alert
    incident_store = incidents or FakeIncidentStore(alert_store)
    return (
        CorrelationService(incident_store, alert_store, clock=lambda: NOW),
        incident_store,
        alert_store,
    )


async def test_a_multi_stage_scenario_becomes_one_escalated_case() -> None:
    """The acceptance criterion in docs/delivery-plan.md M3: scan, auth failures, beaconing
    and a large upload from one asset produce one incident with four alerts from four rules
    and an escalated severity."""
    alerts = [
        stored_alert("D-001", at=T0, severity=3),
        stored_alert("D-002", at=T0 + timedelta(minutes=5), severity=3),
        stored_alert("D-004", at=T0 + timedelta(minutes=25), severity=4),
        stored_alert("D-005", at=T0 + timedelta(minutes=40), severity=4),
    ]
    correlation, incidents, _ = service(alerts)

    outcome = await correlation.correlate(*WINDOW)

    assert (outcome.cases_opened, outcome.cases_extended) == (1, 0)
    assert outcome.alerts_correlated == 4
    [case] = incidents.rows.values()
    assert case.distinct_rule_count == 4
    assert case.severity == 5, "four rules escalate the worst member by one"
    assert case.severity_rationale["escalated"] is True
    assert case.case_number.startswith("AEG-2026-")
    assert case.status is IncidentStatus.new
    assert case.correlation_key == f"src_ip={HOST}"


async def test_the_timeline_records_every_alert_once_in_order() -> None:
    alerts = [
        stored_alert("D-001", at=T0),
        stored_alert("D-002", at=T0 + timedelta(minutes=5)),
    ]
    correlation, incidents, _ = service(alerts)
    await correlation.correlate(*WINDOW)

    [case] = incidents.rows.values()
    detail = await incidents.get(case.id)
    assert detail is not None
    kinds = [entry.entry_type for entry in detail.timeline]
    assert kinds == [TimelineEntryType.alert_fired, TimelineEntryType.alert_fired]
    assert [entry.occurred_at for entry in detail.timeline] == sorted(
        entry.occurred_at for entry in detail.timeline
    )
    assert detail.timeline[0].summary.startswith("D-001 fired on src_ip")
    assert detail.timeline[0].detail["rule_id"] == "D-001"


async def test_running_the_same_window_twice_changes_nothing() -> None:
    """Idempotence, the property M3's acceptance criteria name explicitly."""
    alerts = [
        stored_alert("D-001", at=T0),
        stored_alert("D-002", at=T0 + timedelta(minutes=3)),
    ]
    correlation, incidents, _ = service(alerts)

    first = await correlation.correlate(*WINDOW)
    second = await correlation.correlate(*WINDOW)

    assert first.cases_opened == 1 and first.alerts_correlated == 2
    assert second.cases_opened == 0 and second.cases_extended == 0
    assert second.alerts_correlated == 0
    assert len(incidents.rows) == 1
    [case] = incidents.rows.values()
    detail = await incidents.get(case.id)
    assert detail is not None
    assert len(detail.alert_ids) == 2
    assert len(detail.timeline) == 2, "a case says the same thing about an alert once"


async def test_a_later_alert_joins_the_open_case_rather_than_opening_another() -> None:
    first_batch = [stored_alert("D-001", at=T0)]
    correlation, incidents, alert_store = service(first_batch)
    await correlation.correlate(*WINDOW)

    late = stored_alert("D-004", at=T0 + timedelta(minutes=30), severity=4)
    alert_store.rows[late.id] = late
    outcome = await correlation.correlate(*WINDOW)

    assert (outcome.cases_opened, outcome.cases_extended) == (0, 1)
    assert len(incidents.rows) == 1
    [case] = incidents.rows.values()
    assert case.distinct_rule_count == 2
    assert case.severity == 4, "the case takes the worst of its members"
    assert case.window_end == late.last_seen


async def test_a_case_begins_with_its_earliest_alert_even_when_that_one_comes_later() -> None:
    """Seen live: a signature noticed a worm at once, and the scan that had begun thirteen seconds
    earlier was known a minute later, when its connections were over."""
    match = stored_alert("D-006", at=T0, severity=5)
    correlation, incidents, alert_store = service([match])
    await correlation.correlate(*WINDOW)

    scan = stored_alert("D-001", at=T0 - timedelta(seconds=13))
    alert_store.rows[scan.id] = scan
    outcome = await correlation.correlate(*WINDOW)

    assert (outcome.cases_opened, outcome.cases_extended) == (0, 1)
    [case] = incidents.rows.values()
    assert (case.window_start, case.window_end) == (scan.first_seen, match.last_seen)


async def test_older_days_that_arrive_today_get_cases_of_their_own() -> None:
    """The guide says that older days can be sent by hand. Each of them went into the open case of
    today, however old it was, and the case said nothing about it."""
    correlation, incidents, alert_store = service([stored_alert("D-001", at=T0)])
    await correlation.correlate(*WINDOW)
    [today] = incidents.rows.values()

    opened = []
    for days, minutes in ((5, 0), (4, 0), (4, 40)):
        old = stored_alert("D-004", at=T0 - timedelta(days=days, minutes=minutes))
        alert_store.rows[old.id] = old
        outcome = await correlation.correlate(old.first_seen, old.last_seen)
        opened.append(outcome.cases_opened)

    assert opened == [1, 1, 0], "one for each day, and the second alert of a day finds its case"
    assert incidents.rows[today.id] == today
    assert sorted(case.window_start for case in incidents.rows.values()) == [
        T0 - timedelta(days=5),
        T0 - timedelta(days=4, minutes=40),
        T0,
    ]


async def test_an_alert_that_is_still_going_keeps_its_case_current() -> None:
    """D-004 tells a relationship once a day and moves ``last_seen`` while it lasts. The case
    has to follow, or the next thing that happens to the host hours later would open a second
    case beside the one it belongs in."""
    beacon = stored_alert("D-004", at=T0, severity=4)
    correlation, incidents, alert_store = service([beacon])
    await correlation.correlate(*WINDOW)

    five_hours = T0 + timedelta(hours=5)
    alert_store.rows[beacon.id] = replace(alert_store.rows[beacon.id], last_seen=five_hours)
    later = stored_alert("D-001", at=five_hours + timedelta(minutes=10))
    alert_store.rows[later.id] = later
    outcome = await correlation.correlate(*WINDOW)

    assert (outcome.cases_opened, outcome.cases_extended) == (0, 1)
    [case] = incidents.rows.values()
    assert case.window_end == later.last_seen
    assert case.distinct_rule_count == 2


async def test_a_case_becomes_as_severe_as_its_alert_has_grown_and_says_so() -> None:
    """No new alert arrives, so nothing else in the story would explain why the case moved up
    the queue (ADR-044)."""
    scan = stored_alert("D-001", at=T0, severity=3)
    correlation, incidents, alert_store = service([scan])
    await correlation.correlate(*WINDOW)
    [opened] = incidents.rows.values()

    alert_store.rows[scan.id] = replace(alert_store.rows[scan.id], severity=4, event_count=900)
    await correlation.correlate(*WINDOW)
    await correlation.correlate(*WINDOW)

    [case] = incidents.rows.values()
    assert (opened.severity, case.severity) == (3, 4)
    assert case.severity_rationale["member_max"] == 4 and case.title == opened.title
    said = [entry.summary for entry in incidents.timeline[case.id]]
    assert said[1:] == ["Severity rose from 3 to 4, because one of the alerts grew"], "once"


async def test_a_case_never_follows_an_alert_past_the_maximum_span() -> None:
    beacon = stored_alert("D-004", at=T0)
    correlation, incidents, alert_store = service([beacon])
    await correlation.correlate(*WINDOW)
    far = T0 + MAX_INCIDENT_SPAN + timedelta(hours=3)
    alert_store.rows[beacon.id] = replace(alert_store.rows[beacon.id], last_seen=far)

    await correlation.correlate(*WINDOW)

    [case] = incidents.rows.values()
    assert case.window_end - case.window_start == MAX_INCIDENT_SPAN


async def test_an_open_case_stops_growing_at_the_maximum_span() -> None:
    """The bound `Proposal.joins` enforces within one run, enforced when *extending* too.

    `joins` says in its own docstring "with the whole case still inside `MAX_INCIDENT_SPAN`",
    and that held for alerts grouped in a single correlate call. Extending a case already in the
    database went through `_continues`, which only compared the join gap — so a host alerting
    steadily for days grew one case without limit, which is what the bound exists to prevent: a
    timeline whose beginning has nothing to do with its end.

    Reaching that branch takes some setting up, and the setting up is the point. A single alert
    a day later is refused by the *gap* long before the span matters, which is why the first
    version of this test passed with the bound removed. The case has to already span the maximum
    — built here by a chain of alerts each well inside the gap — before an alert that is close
    enough to join but too far to fit can exist at all.
    """
    step = timedelta(minutes=30)
    chain = [stored_alert("D-001", at=T0 + step * index) for index in range(1, 49)]
    correlation, incidents, alert_store = service(chain)
    await correlation.correlate(T0, T0 + MAX_INCIDENT_SPAN + timedelta(hours=1))

    [grown] = list(incidents.rows.values())
    assert grown.window_end - grown.window_start <= MAX_INCIDENT_SPAN
    opened_so_far = len(incidents.rows)

    # Inside the join gap of what is already there, and past the span once added.
    beyond = stored_alert("D-004", at=grown.window_end + timedelta(minutes=30))
    alert_store.rows[beyond.id] = beyond
    outcome = await correlation.correlate(T0, beyond.last_seen + timedelta(minutes=1))

    assert beyond.last_seen - grown.window_start > MAX_INCIDENT_SPAN, "the probe does not reach"
    assert outcome.cases_extended == 0, "the case grew past MAX_INCIDENT_SPAN"
    assert outcome.cases_opened == 1
    assert len(incidents.rows) == opened_so_far + 1


async def test_a_closed_case_is_never_extended_and_the_new_one_names_it() -> None:
    """A closed case is a judgement somebody made. New evidence gets a new case, which says
    which case came before it."""
    correlation, incidents, alert_store = service([stored_alert("D-001", at=T0)])
    await correlation.correlate(*WINDOW)
    [closed] = incidents.rows.values()
    incidents.rows[closed.id] = replace(
        closed,
        status=IncidentStatus.closed_false_positive,
        closed_at=NOW,
        closure_reason="benign backup client",
    )

    late = stored_alert("D-002", at=T0 + timedelta(minutes=20))
    alert_store.rows[late.id] = late
    outcome = await correlation.correlate(*WINDOW)

    assert outcome.cases_opened == 1 and outcome.cases_extended == 0
    assert len(incidents.rows) == 2
    [new_case] = [row for row in incidents.rows.values() if row.id != closed.id]
    assert new_case.correlation_key == closed.correlation_key
    detail = await incidents.get(new_case.id)
    assert detail is not None
    observations = [e for e in detail.timeline if e.entry_type is TimelineEntryType.observation]
    assert len(observations) == 1
    assert closed.case_number in observations[0].summary
    assert observations[0].detail["previous_status"] == "closed_false_positive"
    assert [o.superseded for o in outcome.outcomes] == [closed.case_number]


@pytest.mark.parametrize("hours", [20, -20])
async def test_a_closed_case_from_another_time_is_not_named(hours: int) -> None:
    """Context, not noise: a case closed last month is not the predecessor of today, nor is
    today's the predecessor of what arrives from last month."""
    correlation, incidents, alert_store = service([stored_alert("D-001", at=T0)])
    await correlation.correlate(*WINDOW)
    [closed] = incidents.rows.values()
    incidents.rows[closed.id] = replace(
        closed, status=IncidentStatus.closed_benign, closed_at=NOW, closure_reason="known good"
    )

    far_away = stored_alert("D-002", at=T0 + timedelta(hours=hours))
    alert_store.rows[far_away.id] = far_away
    outcome = await correlation.correlate(T0 - timedelta(days=1), T0 + timedelta(days=1))

    assert outcome.cases_opened == 1
    assert [o.superseded for o in outcome.outcomes] == [None]


async def test_an_alert_already_in_a_case_is_left_where_it_is() -> None:
    """Correlation adds; it never moves evidence between cases, because an analyst may have
    put it where it is."""
    alerts = [stored_alert("D-001", at=T0), stored_alert("D-002", at=T0 + timedelta(minutes=2))]
    correlation, incidents, _ = service(alerts)
    await correlation.correlate(*WINDOW)
    [case] = incidents.rows.values()
    before = dict(incidents.alerts)

    await correlation.correlate(*WINDOW)

    assert incidents.alerts == before
    assert all(incident == case.id for incident in incidents.alerts.values())


async def test_correlated_alerts_are_not_reconsidered() -> None:
    """The loader asks for open alerts only, so a case's members never regroup."""
    already = stored_alert("D-001", at=T0, status=AlertStatus.correlated)
    fresh = stored_alert("D-002", at=T0 + timedelta(minutes=1))
    correlation, incidents, _ = service([already, fresh])

    outcome = await correlation.correlate(*WINDOW)

    assert outcome.alerts_considered == 1
    [case] = incidents.rows.values()
    assert case.distinct_rule_count == 1


async def test_two_entities_produce_two_cases() -> None:
    alerts = [
        stored_alert("D-001", at=T0, entity="10.10.0.5"),
        stored_alert("D-002", at=T0 + timedelta(minutes=1), entity="10.10.0.9"),
    ]
    correlation, incidents, _ = service(alerts)
    outcome = await correlation.correlate(*WINDOW)
    assert outcome.cases_opened == 2
    assert {row.correlation_key for row in incidents.rows.values()} == {
        "src_ip=10.10.0.5",
        "src_ip=10.10.0.9",
    }


async def test_an_empty_window_is_not_an_error() -> None:
    correlation, incidents, _ = service([])
    outcome = await correlation.correlate(*WINDOW)
    assert (outcome.cases_opened, outcome.alerts_considered) == (0, 0)
    assert incidents.rows == {}


@pytest.mark.parametrize(
    ("start", "end", "message"),
    [
        (T0.replace(tzinfo=None), T0 + timedelta(hours=1), "timezone-aware"),
        (T0, T0, "ends after it starts"),
        (T0, T0 + timedelta(days=8), "at most"),
    ],
    ids=["naive", "empty", "too-long"],
)
async def test_an_interval_that_cannot_be_correlated_is_refused(
    start: datetime, end: datetime, message: str
) -> None:
    correlation, _, _ = service([])
    with pytest.raises(CorrelationRunError, match=message):
        await correlation.correlate(start, end)


async def test_the_summary_names_cases_but_no_alert_content() -> None:
    alerts = [stored_alert("D-001", at=T0), stored_alert("D-002", at=T0 + timedelta(minutes=1))]
    correlation, _, _ = service(alerts)
    summary = summarise(await correlation.correlate(*WINDOW))
    assert summary["cases_opened"] == 1
    assert summary["alerts_correlated"] == 2
    [case] = summary["cases"]  # type: ignore[misc]
    assert case["case_number"].startswith("AEG-")
    assert "evidence" not in str(summary)


async def test_an_alert_whose_case_is_closed_before_it_gets_there_opens_another(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    correlation, incidents, alerts = service([stored_alert("D-001", at=T0)])
    await correlation.correlate(*WINDOW)
    [first] = incidents.rows.values()
    late = stored_alert("D-002", at=T0 + timedelta(minutes=5))
    alerts.rows[late.id] = late
    extend = incidents.extend

    async def closed_a_moment_before(incident_id: UUID, *args: Any, **options: Any) -> int:
        incidents.rows[first.id] = replace(first, status=IncidentStatus.closed_benign)
        return await extend(incident_id, *args, **options)

    monkeypatch.setattr(incidents, "extend", closed_a_moment_before)
    outcome = await correlation.correlate(*WINDOW)

    assert (outcome.cases_opened, outcome.cases_extended, outcome.alerts_correlated) == (1, 0, 1)
    [case] = outcome.outcomes
    assert case.superseded == first.case_number
    assert incidents.alerts[late.id] != first.id


async def test_a_case_closed_between_the_read_and_the_write_absorbs_nothing() -> None:
    """The window Chunk 16 opened: correlation reads a case as open, an analyst closes it, and
    correlation's extend arrives afterwards. The store refuses it — linking would be permanent,
    because the alert flips to `correlated` and can never be relinked to the case it belongs in.
    """
    incidents = FakeIncidentStore()
    opened = await incidents.open_case(
        NewIncident(
            correlation_key=f"src_ip={HOST}",
            title="Port scan from the host",
            severity=3,
            severity_rationale={"result": 3},
            window_start=T0,
            window_end=T0 + timedelta(minutes=1),
            distinct_rule_count=1,
            alert_ids=(uuid4(),),
        ),
        [],
        now=NOW,
    )
    incidents.rows[opened.id] = replace(
        opened, status=IncidentStatus.closed_benign, closed_at=NOW, closure_reason="handled"
    )
    linked = await incidents.extend(
        opened.id,
        [uuid4(), uuid4()],
        [],
        window=Window(T0, T0 + timedelta(hours=3)),
        now=NOW,
    )
    assert linked == 0
    frozen = incidents.rows[opened.id]
    assert frozen.title == "Port scan from the host"
    assert frozen.window_end == opened.window_end
    assert frozen.severity == 3


async def test_what_is_too_much_for_one_run_waits_for_the_next(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """More than five thousand alerts made a run refuse them all, and it refused again ten minutes
    later. The machine that had nothing to do with them had no case all day (ADR-051)."""
    monkeypatch.setattr(correlation_service, "MAX_ALERTS", 4)
    monkeypatch.setattr(correlation_service, "PAGE", 2)
    alerts = [
        stored_alert("D-006", at=T0 + timedelta(minutes=number), entity=f"10.10.0.{number}")
        for number in range(10)
    ]
    correlation, incidents, _ = service(alerts)

    runs = [await correlation.correlate(*WINDOW) for _ in range(3)]

    assert [run.cases_opened for run in runs] == [4, 4, 2]
    assert [run.complete for run in runs] == [False, False, True]
    assert summarise(runs[0])["complete"] is False
    assert len(incidents.rows) == 10
    newest = {outcome.correlation_key for outcome in runs[0].outcomes}
    assert newest == {f"src_ip=10.10.0.{number}" for number in range(6, 10)}


async def test_a_story_that_is_cut_by_the_limit_is_still_one_case(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(correlation_service, "MAX_ALERTS", 2)
    monkeypatch.setattr(correlation_service, "PAGE", 2)
    alerts = [stored_alert("D-001", at=T0 + timedelta(minutes=10 * step)) for step in range(5)]
    correlation, incidents, _ = service(alerts)
    for _ in range(3):
        await correlation.correlate(*WINDOW)
    [case] = incidents.rows.values()
    assert (case.window_start, case.window_end) == (T0, alerts[-1].last_seen)


async def test_a_case_that_cannot_be_stored_does_not_cost_the_others_theirs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    alerts = [
        stored_alert("D-001", at=T0 + timedelta(minutes=number), entity=f"10.10.0.{number}")
        for number in range(3)
    ]
    correlation, incidents, _ = service(alerts)
    open_case = incidents.open_case

    async def failing(incident: NewIncident, *args: Any, **options: Any) -> Any:
        if incident.correlation_key == "src_ip=10.10.0.0":
            raise RuntimeError("this one cannot be stored")
        return await open_case(incident, *args, **options)

    monkeypatch.setattr(incidents, "open_case", failing)
    with pytest.raises(RuntimeError, match="this one cannot be stored"):
        await correlation.correlate(*WINDOW)
    assert {case.correlation_key for case in incidents.rows.values()} == {
        "src_ip=10.10.0.1",
        "src_ip=10.10.0.2",
    }

    monkeypatch.setattr(incidents, "open_case", open_case)
    assert (await correlation.correlate(*WINDOW)).cases_opened == 1, "and it is tried again"
