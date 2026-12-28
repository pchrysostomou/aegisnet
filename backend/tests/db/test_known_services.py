"""Services that somebody knows, against PostgreSQL 16 (revision 0009; ADR-048).

The closure of a case and the services it makes known are one transaction, a service is known once
at a time whoever says it, and an alert that nobody was told of always has a reason on record.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncEngine

from aegisnet.adapters.db.detection_store import SqlAlertStore, SqlRuleStore
from aegisnet.adapters.db.incident_store import SqlIncidentStore
from aegisnet.adapters.db.known_services import SqlKnownServiceStore, known_since, remember
from aegisnet.adapters.db.session import make_session_factory
from aegisnet.domain.enums import AlertStatus, EntityType, IncidentStatus
from aegisnet.domain.ports import (
    AlertFilter,
    AlertRecord,
    IncidentDetail,
    IncidentFilter,
    NewAlert,
    Service,
)
from aegisnet.services.correlation_service import CorrelationService
from aegisnet.services.incident_service import (
    IncidentService,
    StatusChange,
    StatusRefusedError,
)
from aegisnet.services.known_services import KnownServices

pytestmark = [pytest.mark.db, pytest.mark.integration]

T0 = datetime(2026, 9, 6, 0, 0, tzinfo=UTC)
PLUG = "10.10.0.42"
SERVICE = Service(PLUG, "203.0.113.0/24", 443)
BENIGN = IncidentStatus.closed_benign
HOUR = timedelta(hours=1)


@pytest.fixture(autouse=True)
async def clean_tables(migrator_engine: AsyncEngine) -> AsyncIterator[None]:
    async with migrator_engine.begin() as connection:
        for table in ("incident_timeline", "incident_alerts", "alerts", "incidents"):
            await connection.execute(text(f"DELETE FROM {table}"))  # noqa: S608 - fixed names
    yield


class Installation:
    """One installation with a clock that the test moves, and a sweep every hour."""

    def __init__(self, sessions) -> None:  # type: ignore[no-untyped-def]
        self.sessions = sessions
        self.now = T0
        self.alerts = SqlAlertStore(sessions)
        self.incidents = SqlIncidentStore(sessions)
        self.cases = IncidentService(self.incidents, clock=lambda: self.now)
        self.known = KnownServices(SqlKnownServiceStore(sessions), clock=lambda: self.now)

    def beacon(self, *, to: str = "203.0.113.55:443", device: str = PLUG) -> NewAlert:
        """What D-004 says about this hour: one relationship, one key a day."""
        network = to.rpartition(".")[0]
        return NewAlert(
            rule_id="D-004",
            rule_version=2,
            dedup_key=f"D-004:src_ip={device}:{network}:{self.now.date()}",
            severity=4,
            confidence=0.9,
            severity_rationale={"result": 4},
            entity_type=EntityType.src_ip,
            entity_value=device,
            first_seen=self.now,
            last_seen=self.now + timedelta(minutes=59),
            evidence={"destination": to, "connections": 60 + self.now.hour},
            event_count=60 + self.now.hour,
            samples=(),
            assets=(),
        )

    async def hour(self, *alerts: NewAlert) -> int:
        """One hour of traffic, judged at its end."""
        begin, self.now = self.now, self.now + HOUR
        created = await self.alerts.create_many(alerts, self.now)
        correlation = CorrelationService(self.incidents, self.alerts, clock=lambda: self.now)
        await correlation.correlate(begin, self.now)
        return created

    async def open_cases(self) -> list[IncidentDetail]:
        page = await self.incidents.list(IncidentFilter(open_only=True, limit=50))
        found = [await self.incidents.get(case.id) for case in page.items]
        return [case for case in found if case is not None]

    async def stored(self) -> list[AlertRecord]:
        page = await self.alerts.list(AlertFilter(limit=50))
        return sorted(page.items, key=lambda alert: (alert.created_at, alert.dedup_key))

    async def know(self) -> IncidentDetail:
        """Close the one open case as benign and never hear of it again."""
        [case] = await self.open_cases()
        change = await self.cases.change_status(
            case.incident.id, BENIGN, closure_reason="the plug", remember_services=True
        )
        assert change.remembered == (SERVICE,)
        return case


@pytest.fixture
async def home(app_engine: AsyncEngine) -> Installation:
    sessions = make_session_factory(app_engine)
    for rule in ("D-001", "D-004"):
        await SqlRuleStore(sessions).upsert(
            rule_id=rule,
            name=rule,
            version=1,
            base_severity=3,
            window_seconds=3600,
            params={},
            description="test rule",
            mitre_hint=None,
            now=T0,
        )
    return Installation(sessions)


async def test_a_known_service_is_on_record_and_opens_no_case(home: Installation) -> None:
    await home.hour(home.beacon())
    first = await home.know()
    home.now = T0 + timedelta(days=1)

    await home.hour(home.beacon(to="203.0.113.90:443"))
    await home.hour(home.beacon(to="203.0.113.90:443"))

    assert await home.open_cases() == []
    quiet = (await home.stored())[-1]
    assert quiet.status is AlertStatus.suppressed
    # It goes on being told by its alert: when it was last at work, and how much.
    assert quiet.last_seen == T0 + timedelta(days=1, hours=1, minutes=59)
    assert quiet.event_count == 61
    [record] = (await home.known.list()).items
    assert (record.service, record.case_number) == (SERVICE, first.incident.case_number)
    assert (record.last_alert_id, record.last_seen) == (quiet.id, quiet.last_seen)
    detail = await home.alerts.get(quiet.id)
    assert detail is not None and detail.known_service == record


@pytest.mark.parametrize(
    "other",
    [
        {"device": "10.10.0.43"},
        {"to": "203.0.113.55:8443"},
        {"to": "203.0.114.55:443"},
    ],
)
async def test_another_device_port_or_network_is_reported(
    home: Installation, other: dict[str, str]
) -> None:
    await home.hour(home.beacon())
    await home.know()
    home.now = T0 + timedelta(days=1)
    alert = home.beacon(**other)
    await home.hour(replace(alert, dedup_key=f"other:{alert.dedup_key}"))
    [case] = await home.open_cases()
    assert case.services[0].known_since is None


async def test_the_case_and_the_service_change_together(home: Installation) -> None:
    await home.hour(home.beacon())
    [case] = await home.open_cases()
    stale = await home.incidents.set_status(
        case.incident.id,
        expected=IncidentStatus.triaging,  # somebody else moved it on
        target=BENIGN,
        closure_reason=None,
        entry=case.timeline[0],  # type: ignore[arg-type]
        now=home.now,
        remember_services=True,
    )
    assert stale is None and (await home.known.list()).items == ()

    closed = await home.know()
    detail = await home.incidents.get(closed.incident.id)
    assert detail is not None and detail.services[0].known_since == home.now
    assert [e.summary for e in detail.timeline][-2:] == [
        "Status changed from new to closed_benign",
        "One regular connection of this case is known now and opens no case again",
    ]

    home.now += HOUR
    change = await home.cases.change_status(closed.incident.id, IncidentStatus.investigating)
    assert change.taken_back == (SERVICE,)
    assert (await home.known.list()).items == ()


async def test_nothing_is_made_known_that_was_not_on_the_page(home: Installation) -> None:
    await home.hour(home.beacon())
    [page] = await home.open_cases()
    await home.hour(home.beacon(to="198.51.100.7:443"))
    [now] = await home.open_cases()
    assert (page.revision, now.revision) == (1, 2)

    async def close(seen: IncidentDetail) -> StatusChange:
        return await home.cases.change_status(
            page.incident.id, BENIGN, remember_services=True, revision=seen.revision
        )

    with pytest.raises(StatusRefusedError, match="look at it again"):
        await close(page)
    # The same when the second one arrives between the question and the write.
    late = await home.incidents.set_status(
        page.incident.id,
        expected=IncidentStatus.new,
        target=BENIGN,
        closure_reason=None,
        entry=page.timeline[0],  # type: ignore[arg-type]
        now=home.now,
        remember_services=True,
        revision=page.revision,
    )
    assert late is None and await home.open_cases() == [now], "and nothing was written"
    assert (await home.known.list()).items == ()

    assert len((await close(now)).remembered) == 2


async def test_a_service_that_is_reported_again_is_told_with_the_next_sweep(
    home: Installation,
) -> None:
    """Not on the next day. Whoever takes a service off the list wants to hear of it now."""
    await home.hour(home.beacon())
    await home.know()
    home.now = T0 + timedelta(days=1)
    await home.hour(home.beacon())
    [known] = (await home.known.list()).items
    before = (await home.stored())[-1]

    await home.known.report_again(known.id)

    # What happened before that moment is no news, however often it is swept.
    assert await home.alerts.create_many([replace(home.beacon(), last_seen=home.now)], T0) == 0
    assert await home.hour(home.beacon()) == 1
    assert await home.hour(home.beacon()) == 0, "told once, not once an hour"
    stored = await home.stored()
    assert before in stored, "what was kept quiet stays as it was"
    [news] = [alert for alert in stored if ":after=" in alert.dedup_key]
    assert news.status is AlertStatus.correlated and news.event_count == 62
    [case] = await home.open_cases()
    assert case.alert_ids == (news.id,)


async def test_a_service_can_be_known_again_on_the_same_day(home: Installation) -> None:
    await home.hour(home.beacon())
    await home.know()
    home.now = T0 + timedelta(days=1)
    await home.hour(home.beacon())
    [first] = (await home.known.list()).items
    await home.known.report_again(first.id)
    await home.hour(home.beacon())

    await home.know()
    await home.hour(home.beacon())

    assert await home.open_cases() == []
    [again] = (await home.known.list()).items
    quiet = [a for a in await home.stored() if a.status is AlertStatus.suppressed]
    assert again.id != first.id and [again.last_alert_id] == [alert.id for alert in quiet]


async def test_two_cases_that_know_the_same_service_know_it_once(home: Installation) -> None:
    """Two days of the same plug, closed by two people at the same moment."""
    await home.hour(home.beacon())
    home.now = T0 + timedelta(days=3)
    await home.hour(home.beacon())
    cases = await home.open_cases()
    assert len(cases) == 2
    changes = await asyncio.gather(
        *(
            home.cases.change_status(case.incident.id, BENIGN, remember_services=True)
            for case in cases
        )
    )
    assert sorted(len(change.remembered) for change in changes) == [0, 1]
    assert len((await home.known.list()).items) == 1

    # The case that had nothing left to make known has nothing to take back either.
    [idle] = [c for c in changes if not c.remembered]
    reopened = await home.cases.change_status(idle.incident.id, IncidentStatus.investigating)
    assert reopened.taken_back == () and len((await home.known.list()).items) == 1


async def test_a_case_can_be_about_more_services_than_a_statement_has_arguments(
    home: Installation,
) -> None:
    """PostgreSQL takes 32,767 of them, and each service took three. So a case about 11,000 could
    neither be read nor closed."""
    await home.hour(home.beacon())
    [case] = await home.open_cases()
    first = ip_address("100.64.0.0")
    many = [Service(PLUG, f"{first + 256 * number}/24", 443) for number in range(11_000)]
    async with home.sessions() as session, session.begin():
        assert await known_since(session, many) == {}
        remembered = await remember(session, case.incident.id, many, by=None, now=home.now)
        again = await remember(session, case.incident.id, [*many, SERVICE], by=None, now=home.now)
        known = await known_since(session, [*many, SERVICE, Service(PLUG, "192.0.2.0/24", 443)])
    assert set(remembered) == set(many) and again == (SERVICE,)
    assert known == dict.fromkeys([*many, SERVICE], home.now)


async def test_no_alert_is_kept_quiet_without_a_reason(
    home: Installation, app_engine: AsyncEngine
) -> None:
    await home.hour(home.beacon())
    with pytest.raises(IntegrityError, match="suppressed_for_a_reason"):
        async with app_engine.begin() as connection:
            await connection.execute(text("UPDATE alerts SET status = 'suppressed'"))


async def test_the_runtime_role_cannot_remove_the_record_of_a_decision(
    home: Installation, app_engine: AsyncEngine
) -> None:
    await home.hour(home.beacon())
    await home.know()
    with pytest.raises(ProgrammingError, match="permission denied"):
        async with app_engine.begin() as connection:
            await connection.execute(text("DELETE FROM known_services"))
