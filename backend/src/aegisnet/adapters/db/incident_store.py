"""SQL implementation of the incident ports (Milestone 3, revision 0004; ADR-023).

Two constraints do the work that would otherwise need a lock. ``incident_alerts`` has a
UNIQUE on ``alert_id``, so an alert belongs to exactly one case however many times
correlation runs; and ``incident_timeline`` has a UNIQUE on
``(incident_id, entry_type, alert_id)``, so a case says the same thing about an alert once.
Both inserts are ``ON CONFLICT DO NOTHING``, which is what makes a re-run a no-op rather than
a duplicate — the property `docs/delivery-plan.md` M3 asks for.

The case number comes from a sequence rather than from a count, because two runs asking for
"the next one" at the same moment must not both get it.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import ColumnElement, and_, func, select, text, tuple_, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from aegisnet.adapters.db.detection_store import alert_record, hold_alerts
from aegisnet.adapters.db.known_services import known_since, remember, take_back
from aegisnet.adapters.db.models import (
    Alert,
    AlertAsset,
    AlertEvent,
    Asset,
    DetectionRule,
    Event,
    Incident,
    IncidentAlert,
    IncidentNote,
    IncidentTimelineEntry,
    IngestBatch,
    KnownService,
    User,
)
from aegisnet.domain.correlation import MAX_INCIDENT_SPAN
from aegisnet.domain.enums import (
    AlertStatus,
    IncidentAlertSource,
    IncidentStatus,
    TimelineEntryType,
)
from aegisnet.domain.incidents import (
    CLOSED_STATUSES,
    Window,
    case_number,
    describe_case,
    is_closed,
    severity_rose,
)
from aegisnet.domain.known_services import now_known, reported_again, services_of
from aegisnet.domain.pagination import decode_time_id, encode_time_id
from aegisnet.domain.ports import (
    DETAIL_TIMELINE_LIMIT,
    AlertRecord,
    CaseService,
    IncidentDetail,
    IncidentFilter,
    IncidentRecord,
    NewIncident,
    NewTimelineEntry,
    NoteRecord,
    Page,
    Service,
    StatusMoved,
    TimelineEntryRecord,
)

CASE_SEQUENCE = "incident_case_seq"
CORRELATION_LOCK = 0x41454749  # "AEGI": any constant will do, as long as nothing else uses it
_CLOSED = tuple(status.value for status in sorted(CLOSED_STATUSES, key=lambda s: s.value))


def _incident(row: Incident) -> IncidentRecord:
    return IncidentRecord(
        id=row.id,
        case_number=row.case_number,
        title=row.title,
        severity=row.severity,
        severity_rationale=dict(row.severity_rationale),
        status=row.status,
        primary_asset_id=row.primary_asset_id,
        correlation_key=row.correlation_key,
        window_start=row.window_start,
        window_end=row.window_end,
        distinct_rule_count=row.distinct_rule_count,
        assigned_to=row.assigned_to,
        closed_at=row.closed_at,
        closure_reason=row.closure_reason,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _note(row: IncidentNote, author_name: str | None) -> NoteRecord:
    return NoteRecord(
        id=row.id,
        incident_id=row.incident_id,
        author_id=row.author_id,
        body=row.body,
        created_at=row.created_at,
        author_name=author_name,
    )


def _entry(row: IncidentTimelineEntry, actor_name: str | None) -> TimelineEntryRecord:
    return TimelineEntryRecord(
        id=row.id,
        incident_id=row.incident_id,
        occurred_at=row.occurred_at,
        entry_type=row.entry_type,
        summary=row.summary,
        detail=dict(row.detail),
        alert_id=row.alert_id,
        actor_user_id=row.actor_user_id,
        created_at=row.created_at,
        actor_name=actor_name,
    )


# Each with what the account behind it is called, if there is one (ADR-053).
_NOTES = select(IncidentNote, User.display_name).outerjoin(User, User.id == IncidentNote.author_id)
_ENTRIES = select(IncidentTimelineEntry, User.display_name).outerjoin(
    User, User.id == IncidentTimelineEntry.actor_user_id
)


class SqlIncidentStore:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = session_factory

    @asynccontextmanager
    async def exclusive(self) -> AsyncIterator[None]:
        """An advisory lock tied to its own transaction, so PostgreSQL releases it when the run
        ends however it ends, a killed worker included. Waiting is bounded by the statement
        timeout of the engine the caller chose."""
        async with self._sessions() as session, session.begin():
            await session.execute(select(func.pg_advisory_xact_lock(CORRELATION_LOCK)))
            yield

    async def open_case(
        self,
        incident: NewIncident,
        entries: Sequence[NewTimelineEntry],
        *,
        now: datetime,
        source: IncidentAlertSource = IncidentAlertSource.correlation_engine,
    ) -> IncidentRecord:
        async with self._sessions() as session, session.begin():
            ordinal: int = (
                await session.execute(select(func.nextval(text(f"'{CASE_SEQUENCE}'"))))
            ).scalar_one()
            row = Incident(
                case_number=case_number(now.year, int(ordinal)),
                title=incident.title,
                severity=incident.severity,
                severity_rationale=incident.severity_rationale,
                status=IncidentStatus.new,
                primary_asset_id=incident.primary_asset_id,
                correlation_key=incident.correlation_key,
                window_start=incident.window_start,
                window_end=incident.window_end,
                distinct_rule_count=incident.distinct_rule_count,
                created_at=now,
                updated_at=now,
            )
            session.add(row)
            await session.flush()
            if await self._link(session, row.id, incident.alert_ids, source=source, now=now):
                await self._describe(session, row.id, incident.correlation_key, now=now)
            await self._append(session, row.id, entries, now=now)
            await session.refresh(row)
            return _incident(row)

    async def open_near(self, correlation_key: str, near: Window) -> tuple[IncidentRecord, ...]:
        return await self._near(correlation_key, near, Incident.status.notin_(_CLOSED))

    async def closed_near(self, correlation_key: str, near: Window) -> tuple[IncidentRecord, ...]:
        return await self._near(correlation_key, near, Incident.status.in_(_CLOSED))

    async def _near(
        self, correlation_key: str, near: Window, which: ColumnElement[bool]
    ) -> tuple[IncidentRecord, ...]:
        statement = (
            select(Incident)
            .where(
                Incident.correlation_key == correlation_key,
                Incident.window_end >= near.start,
                Incident.window_start <= near.end,
                which,
            )
            .order_by(Incident.window_end.desc(), Incident.created_at.desc())
        )
        async with self._sessions() as session:
            return tuple(_incident(row) for row in (await session.execute(statement)).scalars())

    async def extend(
        self,
        incident_id: UUID,
        alert_ids: Sequence[UUID],
        entries: Sequence[NewTimelineEntry],
        *,
        window: Window,
        now: datetime,
        source: IncidentAlertSource = IncidentAlertSource.correlation_engine,
    ) -> int:
        async with self._sessions() as session, session.begin():
            # Correlation read this case as open in an earlier transaction. Between then and
            # now an analyst may have closed it, and a closed case never absorbs a new alert
            # (ADR-023) — so the status is re-read under a row lock, which serialises against
            # the compare-and-set in `set_status`. Linking anyway would be permanent: the
            # alert would flip to `correlated`, and neither the open queue nor a later
            # correlation run would ever surface it again.
            case = (
                await session.execute(
                    select(Incident.status, Incident.correlation_key)
                    .where(Incident.id == incident_id)
                    .with_for_update()
                )
            ).one_or_none()
            if case is None or case.status in _CLOSED:
                return 0
            linked = await self._link(session, incident_id, alert_ids, source=source, now=now)
            await self._append(session, incident_id, entries, now=now)
            if linked:
                await self._describe(
                    session, incident_id, case.correlation_key, now=now, window=window
                )
            return linked

    async def _describe(
        self,
        session: AsyncSession,
        incident_id: UUID,
        correlation_key: str,
        *,
        now: datetime,
        window: Window | None = None,
    ) -> int:
        """Title, severity, rule count and machine from every alert the case holds; returns the
        severity."""
        members = await session.execute(
            select(DetectionRule.rule_id, Alert.severity)
            .join(Alert, Alert.rule_id == DetectionRule.id)
            .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .where(IncidentAlert.incident_id == incident_id)
        )
        # What the inventory called the machine when its latest alert was raised.
        machine = (
            await session.execute(
                select(Asset.id, Asset.hostname)
                .join(AlertAsset, AlertAsset.asset_id == Asset.id)
                .join(Alert, Alert.id == AlertAsset.alert_id)
                .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
                .where(IncidentAlert.incident_id == incident_id)
                .order_by(Alert.first_seen.desc(), Alert.id.desc())
                .limit(1)
            )
        ).one_or_none()
        described = describe_case(
            correlation_key,
            [(rule, level) for rule, level in members],
            hostname=None if machine is None else machine.hostname,
        )
        await session.execute(
            update(Incident)
            .where(Incident.id == incident_id)
            .values(
                severity=described.severity.value,
                severity_rationale=described.severity.rationale(),
                title=described.title,
                primary_asset_id=Incident.primary_asset_id if machine is None else machine.id,
                # It grows and never shrinks. PostgreSQL's least() and greatest() ignore a NULL.
                window_start=func.least(Incident.window_start, window.start if window else None),
                window_end=func.greatest(Incident.window_end, window.end if window else None),
                distinct_rule_count=described.severity.distinct_rules,
                updated_at=now,
            )
        )
        return described.severity.value

    async def follow_alerts(self, now: datetime) -> int:
        async with self._sessions() as session, session.begin():
            return await self._follow(session, Incident.status.notin_(_CLOSED), now=now)

    async def _follow(
        self, session: AsyncSession, which: ColumnElement[bool], *, now: datetime
    ) -> int:
        """Let each of these cases reach as far as its alerts and be as severe. Returns how many
        have changed."""
        latest = (
            select(
                IncidentAlert.incident_id,
                func.max(Alert.last_seen).label("last_seen"),
                func.max(Alert.severity).label("severity"),
            )
            .join(Alert, Alert.id == IncidentAlert.alert_id)
            .join(Incident, Incident.id == IncidentAlert.incident_id)
            .where(which)
            .group_by(IncidentAlert.incident_id)
            .subquery()
        )
        end = func.least(latest.c.last_seen, Incident.window_start + MAX_INCIDENT_SPAN)
        # `which` is said again in both, because of a row that somebody else had locked only its
        # own columns are read a second time.
        moved = (
            update(Incident)
            .where(Incident.id == latest.c.incident_id, which, Incident.window_end < end)
            .values(window_end=end, updated_at=now)
            .returning(Incident.id)
            .execution_options(synchronize_session=False)
        )
        grown = (
            select(Incident.id, Incident.correlation_key, Incident.severity)
            .join(latest, latest.c.incident_id == Incident.id)
            .where(
                latest.c.severity > Incident.severity_rationale["member_max"].as_integer(), which
            )
            # No stronger than the update that follows. Whoever is writing a note holds the key of
            # the case and waits for that case, so a lock on the key would wait for them in turn.
            .with_for_update(of=Incident, key_share=True)
        )
        changed = set((await session.execute(moved)).scalars().all())
        for case in (await session.execute(grown)).all():
            severity = await self._describe(session, case.id, case.correlation_key, now=now)
            if severity != case.severity:
                line = NewTimelineEntry(
                    occurred_at=now,
                    entry_type=TimelineEntryType.observation,
                    summary=severity_rose(case.severity, severity),
                )
                await self._append(session, case.id, [line], now=now)
            changed.add(case.id)
        return len(changed)

    async def _settle(
        self,
        session: AsyncSession,
        incident_id: UUID,
        expected: IncidentStatus,
        revision: int | None,
        now: datetime,
    ) -> bool:
        """What a case that is about to be closed gets judged for. A sweep that is writing to one
        of its alerts is waited for, and the case takes over what it wrote, because nobody comes
        back to a closed case. A sweep that begins later finds the case closed (ADR-044).

        False when somebody judges ``revision`` and the case holds more than that. The case is
        locked before its alerts, as `extend` does it, so nothing joins it after that answer."""
        case = and_(Incident.id == incident_id, Incident.status == expected)
        await session.execute(select(Incident.id).where(case).with_for_update(key_share=True))
        members = select(IncidentAlert.alert_id).where(IncidentAlert.incident_id == incident_id)
        await hold_alerts(session, Alert.id.in_(members))
        if revision is not None and await self._revision(session, incident_id) != revision:
            return False
        # A moment earlier than the closure, so that the timeline tells it before.
        await self._follow(session, case, now=now - timedelta.resolution)
        return True

    async def _revision(self, session: AsyncSession, incident_id: UUID) -> int:
        mine = IncidentAlert.incident_id == incident_id
        signatures = (
            select(IncidentAlert.alert_id, Event.sig_signature_id)
            .join(AlertEvent, AlertEvent.alert_id == IncidentAlert.alert_id)
            .join(Event, Event.id == AlertEvent.event_id)
            .where(mine, Event.sig_signature_id.is_not(None))
            .distinct()
        )
        severities = (
            select(func.coalesce(func.sum(Alert.severity), 0))
            .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .where(mine)
        )
        matched = select(func.count()).select_from(signatures.subquery())
        both = select(severities.scalar_subquery() + matched.scalar_subquery())
        revision: int = (await session.execute(both)).scalar_one()
        return revision

    async def already_linked(self, alert_ids: Sequence[UUID]) -> set[UUID]:
        if not alert_ids:
            return set()
        statement = select(IncidentAlert.alert_id).where(IncidentAlert.alert_id.in_(alert_ids))
        async with self._sessions() as session:
            return set((await session.execute(statement)).scalars().all())

    async def set_status(
        self,
        incident_id: UUID,
        *,
        expected: IncidentStatus,
        target: IncidentStatus,
        closure_reason: str | None,
        entry: NewTimelineEntry,
        now: datetime,
        remember_services: bool = False,
        revision: int | None = None,
    ) -> StatusMoved | None:
        closing = is_closed(target)
        async with self._sessions() as session, session.begin():
            if closing and not await self._settle(session, incident_id, expected, revision, now):
                return None
            # The expected status is in the WHERE, not in a SELECT the caller made first: two
            # analysts deciding at the same moment is ordinary, and the loser has to be told.
            changed = (
                await session.execute(
                    update(Incident)
                    .where(Incident.id == incident_id, Incident.status == expected)
                    .values(
                        status=target,
                        # ck_incidents_closed_at_matches_status is an equality in both
                        # directions, so these move in the same statement as the status —
                        # and a reopened case stops carrying the reason it was closed for.
                        closed_at=now if closing else None,
                        closure_reason=closure_reason if closing else None,
                        updated_at=now,
                    )
                    .returning(Incident.id)
                )
            ).scalar_one_or_none()
            if changed is None:
                return None
            await self._append_one(session, incident_id, entry, now=now)
            by = entry.actor_user_id
            remembered: tuple[Service, ...] = ()
            taken_back: tuple[Service, ...] = ()
            if remember_services:
                services = await self._services(session, incident_id)
                remembered = await remember(session, incident_id, services, by=by, now=now)
            elif not closing:
                mine = KnownService.incident_id == incident_id
                taken_back = await take_back(session, mine, by=by, now=now)
            for services, tell in ((remembered, now_known), (taken_back, reported_again)):
                if services:
                    line = NewTimelineEntry(
                        # A moment later than the move itself, so that the timeline tells it after.
                        occurred_at=now + timedelta.resolution,
                        entry_type=TimelineEntryType.observation,
                        summary=tell(len(services)),
                        actor_user_id=by,
                    )
                    await self._append_one(session, incident_id, line, now=now)
            row = (
                await session.execute(select(Incident).where(Incident.id == incident_id))
            ).scalar_one()
            return StatusMoved(_incident(row), remembered=remembered, taken_back=taken_back)

    async def _services(self, session: AsyncSession, incident_id: UUID) -> tuple[Service, ...]:
        members = await session.execute(
            select(DetectionRule.rule_id, Alert.entity_value, Alert.evidence)
            .join(Alert, Alert.rule_id == DetectionRule.id)
            .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .where(IncidentAlert.incident_id == incident_id)
        )
        return services_of(member._tuple() for member in members)

    async def add_note(
        self,
        incident_id: UUID,
        *,
        body: str,
        author_id: UUID | None,
        entry: NewTimelineEntry,
        now: datetime,
    ) -> NoteRecord | None:
        async with self._sessions() as session, session.begin():
            present = (
                await session.execute(select(Incident.id).where(Incident.id == incident_id))
            ).scalar_one_or_none()
            if present is None:
                return None
            row = IncidentNote(
                incident_id=incident_id, author_id=author_id, body=body, created_at=now
            )
            session.add(row)
            await session.flush()
            # The timeline says a note exists and how long it is, never what it said: one copy
            # of an analyst's prose, in the table that will not let the app role rewrite it.
            await self._append_one(
                session,
                incident_id,
                replace(entry, detail={**entry.detail, "note_id": str(row.id)}),
                now=now,
            )
            await session.execute(
                update(Incident).where(Incident.id == incident_id).values(updated_at=now)
            )
            await session.refresh(row)
            author = select(User.display_name).where(User.id == author_id)
            return _note(row, (await session.execute(author)).scalar_one_or_none())

    async def add_timeline_entry(
        self, incident_id: UUID, entry: NewTimelineEntry, *, now: datetime
    ) -> None:
        async with self._sessions() as session, session.begin():
            await self._append_one(session, incident_id, entry, now=now)

    async def list_notes(
        self, incident_id: UUID, *, limit: int, cursor: str | None
    ) -> Page[NoteRecord]:
        statement = _NOTES.where(IncidentNote.incident_id == incident_id)
        if cursor:
            created_at, ident = decode_time_id(cursor)
            statement = statement.where(
                tuple_(IncidentNote.created_at, IncidentNote.id) < (created_at, ident)
            )
        statement = statement.order_by(
            IncidentNote.created_at.desc(), IncidentNote.id.desc()
        ).limit(limit + 1)
        async with self._sessions() as session:
            rows = (await session.execute(statement)).all()
        notes = tuple(_note(row, name) for row, name in rows[:limit])
        return Page(
            items=notes,
            next_cursor=(
                encode_time_id(notes[-1].created_at, notes[-1].id) if len(rows) > limit else None
            ),
        )

    async def list_timeline(
        self, incident_id: UUID, *, limit: int, cursor: str | None
    ) -> Page[TimelineEntryRecord]:
        statement = _ENTRIES.where(IncidentTimelineEntry.incident_id == incident_id)
        if cursor:
            occurred_at, ident = decode_time_id(cursor)
            statement = statement.where(
                tuple_(IncidentTimelineEntry.occurred_at, IncidentTimelineEntry.id)
                > (occurred_at, ident)
            )
        statement = statement.order_by(
            IncidentTimelineEntry.occurred_at, IncidentTimelineEntry.id
        ).limit(limit + 1)
        async with self._sessions() as session:
            rows = (await session.execute(statement)).all()
        entries = tuple(_entry(row, name) for row, name in rows[:limit])
        return Page(
            items=entries,
            next_cursor=(
                encode_time_id(entries[-1].occurred_at, entries[-1].id)
                if len(rows) > limit
                else None
            ),
        )

    async def list(self, query: IncidentFilter) -> Page[IncidentRecord]:
        statement = select(Incident)
        if query.status is not None:
            statement = statement.where(Incident.status == query.status)
        if query.open_only:
            statement = statement.where(Incident.status.notin_(_CLOSED))
        if query.severity_min is not None:
            statement = statement.where(Incident.severity >= query.severity_min)
        if query.correlation_key is not None:
            statement = statement.where(Incident.correlation_key == query.correlation_key)
        if query.cursor:
            created_at, ident = decode_time_id(query.cursor)
            statement = statement.where(
                tuple_(Incident.created_at, Incident.id) < (created_at, ident)
            )
        statement = statement.order_by(Incident.created_at.desc(), Incident.id.desc()).limit(
            query.limit + 1
        )
        async with self._sessions() as session:
            rows = list((await session.execute(statement)).scalars().all())
        items = [_incident(row) for row in rows[: query.limit]]
        cursor = (
            encode_time_id(rows[query.limit - 1].created_at, rows[query.limit - 1].id)
            if len(rows) > query.limit
            else None
        )
        return Page(items=tuple(items), next_cursor=cursor)

    async def get(
        self, incident_id: UUID, *, timeline_limit: int = DETAIL_TIMELINE_LIMIT
    ) -> IncidentDetail | None:
        async with self._sessions() as session:
            row = (
                await session.execute(select(Incident).where(Incident.id == incident_id))
            ).scalar_one_or_none()
            return None if row is None else await self._detail(session, row, timeline_limit)

    async def get_by_case_number(
        self, case_number_value: str, *, timeline_limit: int = DETAIL_TIMELINE_LIMIT
    ) -> IncidentDetail | None:
        async with self._sessions() as session:
            row = (
                await session.execute(
                    select(Incident).where(Incident.case_number == case_number_value)
                )
            ).scalar_one_or_none()
            return None if row is None else await self._detail(session, row, timeline_limit)

    async def is_from_datasets(self, incident_id: UUID) -> bool:
        evidence = (
            select(func.bool_and(IngestBatch.dataset_id.is_not(None)))
            .select_from(IncidentAlert)
            .join(AlertEvent, AlertEvent.alert_id == IncidentAlert.alert_id)
            .join(Event, Event.id == AlertEvent.event_id)
            .join(IngestBatch, IngestBatch.id == Event.batch_id)
            .where(IncidentAlert.incident_id == incident_id)
        )
        async with self._sessions() as session:
            # NULL, which is no answer, when the case has no event on record.
            return bool((await session.execute(evidence)).scalar_one())

    # ------------------------------------------------------------------ internals

    async def _detail(
        self, session: AsyncSession, row: Incident, timeline_limit: int
    ) -> IncidentDetail:
        # Before the alerts are read. What joins in between is shown and not counted, and whoever
        # closes the case then is asked to look again, rather than not told.
        revision = await self._revision(session, row.id)
        alerts = (
            await session.execute(
                select(Alert, DetectionRule.rule_id)
                .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
                .join(DetectionRule, DetectionRule.id == Alert.rule_id)
                .where(IncidentAlert.incident_id == row.id)
                .order_by(Alert.first_seen, Alert.id)
            )
        ).all()
        # The newest entries, then turned back into the order things happened. A long case's
        # recent history is the part an analyst needs; the rest is a page away.
        newest = (
            await session.execute(
                _ENTRIES.where(IncidentTimelineEntry.incident_id == row.id)
                .order_by(IncidentTimelineEntry.occurred_at.desc(), IncidentTimelineEntry.id.desc())
                .limit(timeline_limit + 1)
            )
        ).all()
        records: tuple[AlertRecord, ...] = tuple(
            alert_record(alert, rule) for alert, rule in alerts
        )
        services = services_of((a.rule_id, a.entity_value, a.evidence) for a in records)
        since = await known_since(session, services)
        return IncidentDetail(
            services=tuple(CaseService(service, since.get(service)) for service in services),
            incident=_incident(row),
            alert_ids=tuple(record.id for record in records),
            timeline=tuple(
                _entry(entry, name) for entry, name in reversed(newest[:timeline_limit])
            ),
            alerts=records,
            timeline_truncated=len(newest) > timeline_limit,
            revision=revision,
        )

    async def _link(
        self,
        session: AsyncSession,
        incident_id: UUID,
        alert_ids: Sequence[UUID],
        *,
        source: IncidentAlertSource,
        now: datetime,
    ) -> int:
        if not alert_ids:
            return 0
        statement = (
            pg_insert(IncidentAlert)
            .values(
                [
                    {
                        "incident_id": incident_id,
                        "alert_id": alert_id,
                        "added_at": now,
                        "added_by": source,
                    }
                    for alert_id in alert_ids
                ]
            )
            # An alert already in a case stays where it is: one alert, one case.
            .on_conflict_do_nothing(index_elements=["alert_id"])
            .returning(IncidentAlert.alert_id)
        )
        linked = list((await session.execute(statement)).scalars().all())
        if linked:
            await hold_alerts(session, Alert.id.in_(linked))
            await session.execute(
                update(Alert)
                .where(Alert.id.in_(linked), Alert.status == AlertStatus.open)
                .values(status=AlertStatus.correlated)
            )
        return len(linked)

    async def _append(
        self,
        session: AsyncSession,
        incident_id: UUID,
        entries: Sequence[NewTimelineEntry],
        *,
        now: datetime,
    ) -> None:
        if not entries:
            return
        await session.execute(
            pg_insert(IncidentTimelineEntry)
            .values(
                [
                    {
                        "incident_id": incident_id,
                        "occurred_at": entry.occurred_at,
                        "entry_type": entry.entry_type,
                        "summary": entry.summary,
                        "detail": entry.detail,
                        "alert_id": entry.alert_id,
                        "actor_user_id": entry.actor_user_id,
                        "created_at": now,
                    }
                    for entry in entries
                ]
            )
            # A case says the same thing about an alert once, however often correlation runs.
            .on_conflict_do_nothing(
                index_elements=["incident_id", "entry_type", "alert_id"],
            )
        )

    async def _append_one(
        self,
        session: AsyncSession,
        incident_id: UUID,
        entry: NewTimelineEntry,
        *,
        now: datetime,
    ) -> None:
        """One line, inserted plainly.

        Deliberately not ``_append``: that one's ``ON CONFLICT DO NOTHING`` exists so a
        repeated correlation run says the same thing about an alert once. A person changing a
        status twice is saying two things, and both belong in the story.
        """
        session.add(
            IncidentTimelineEntry(
                incident_id=incident_id,
                occurred_at=entry.occurred_at,
                entry_type=entry.entry_type,
                summary=entry.summary,
                detail=entry.detail,
                alert_id=entry.alert_id,
                actor_user_id=entry.actor_user_id,
                created_at=now,
            )
        )
        await session.flush()
